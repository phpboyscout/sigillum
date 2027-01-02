package ceremony

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strconv"

	"github.com/theupdateframework/go-tuf/v2/metadata"

	"gitlab.com/phpboyscout/go/errors"
	"gitlab.com/phpboyscout/go/signing-tuf/repo"
)

const (
	publishedFolder = "published"
	stepPrefix      = "step-"

	folderPerm = 0o755
	filePerm   = 0o644
)

// Folder is what the key holders pass between them: the files that are published now,
// and the steps that follow.
type Folder struct {
	// Published is nil when nothing is.
	Published *State
	Steps     []Step

	path string
}

var roleFile = regexp.MustCompile(`^([1-9][0-9]{0,17})\.(root|targets)\.json$`)

// ReadPublished reads the newest root and top-level targets from a copy of a
// repository. Any other file is passed over. It checks the signatures, but an expired
// file is accepted, because replacing one is what a ceremony may be for.
func ReadPublished(path string) (*State, error) {
	entries, err := os.ReadDir(path)
	if err != nil {
		return nil, errors.Wrap(err, "reading what is published")
	}

	newest := map[string]int64{}

	for _, entry := range entries {
		if match := roleFile.FindStringSubmatch(entry.Name()); match != nil {
			// The pattern leaves nothing that can't be parsed.
			version, _ := strconv.ParseInt(match[1], 10, 64)
			newest[match[2]] = max(newest[match[2]], version)
		}
	}

	if newest[metadata.ROOT] == 0 || newest[metadata.TARGETS] == 0 {
		return nil, errors.Wrapf(ErrFolder, "%s has no numbered root.json and targets.json", path)
	}

	state := &State{}
	if state.Root, err = readRole[metadata.RootType](path, metadata.ROOT, newest[metadata.ROOT]); err != nil {
		return nil, err
	}

	if state.Targets, err = readRole[metadata.TargetsType](path, metadata.TARGETS, newest[metadata.TARGETS]); err != nil {
		return nil, err
	}

	return state, errors.Wrap(verifyPublished(state), path)
}

func verifyPublished(s *State) error {
	if err := repo.CheckRootSignatures(s.Root, nil); err != nil {
		return err //nolint:wrapcheck // the caller names the folder
	}

	if err := s.Root.VerifyDelegate(metadata.TARGETS, s.Targets); err != nil {
		return errors.Wrapf(ErrFolder, "the root doesn't trust the top-level targets: %s", err)
	}

	layouts, err := readLayouts(s.Targets)
	s.Layouts = layouts

	return err
}

func fileName(role string, version int64) string { return fmt.Sprintf("%d.%s.json", version, role) }

func readRole[T metadata.Roles](folder, role string, version int64) (*metadata.Metadata[T], error) {
	path := filepath.Join(folder, fileName(role, version))

	content, err := os.ReadFile(path)
	if err != nil {
		return nil, errors.Wrap(err, "reading a role")
	}

	read, err := repo.Read[T](path, content)
	if err != nil {
		return nil, err //nolint:wrapcheck // names the file already
	}

	if got := versionOf(read); got != version {
		return nil, errors.Wrapf(ErrFolder, "%s is really version %d", path, got)
	}

	return read, nil
}

func versionOf(role any) int64 {
	switch role := role.(type) {
	case *root:
		return role.Signed.Version
	case *targets:
		return role.Signed.Version
	default:
		return 0
	}
}

// New is a folder at path that Create hasn't written yet.
func New(path string, published *State, steps []Step) *Folder {
	return &Folder{Published: published, Steps: steps, path: path}
}

// Create writes a new folder, and refuses one that has anything in it.
func (f *Folder) Create() error {
	if entries, err := os.ReadDir(f.path); err == nil && len(entries) > 0 {
		return errors.Wrapf(ErrFolder, "%s is not empty", f.path)
	}

	if f.Published != nil {
		if err := writeStep(filepath.Join(f.path, publishedFolder), Step{Root: f.Published.Root, Targets: f.Published.Targets}); err != nil {
			return err
		}
	}

	return f.save()
}

func (f *Folder) save() error {
	for i, step := range f.Steps {
		if err := writeStep(filepath.Join(f.path, StepName(i)), step); err != nil {
			return err
		}
	}

	return nil
}

// StepName is the folder that holds a step, counting from 0.
func StepName(i int) string { return stepPrefix + strconv.Itoa(i+1) }

func writeStep(path string, step Step) error {
	if err := os.MkdirAll(path, folderPerm); err != nil {
		return errors.Wrap(err, "making a folder")
	}

	if step.Root != nil {
		if err := writeRole(path, metadata.ROOT, step.Root); err != nil {
			return err
		}
	}

	return writeRole(path, metadata.TARGETS, step.Targets)
}

func writeRole[T metadata.Roles](folder, name string, role *metadata.Metadata[T]) error {
	content, err := role.ToBytes(false)
	if err != nil {
		return errors.Wrapf(err, "encoding the %s role", name)
	}

	path := filepath.Join(folder, fileName(name, versionOf(role)))

	// A key holder may pull the stick out at any time, so never half a file.
	temporary := path + ".new"
	if err := os.WriteFile(temporary, content, filePerm); err != nil { //nolint:gosec // it is public, and other holders read it
		return errors.Wrap(err, "writing a role")
	}

	return errors.Wrap(os.Rename(temporary, path), "writing a role")
}

// Open reads a folder that Create made, and refuses one with anything else in it.
func Open(path string) (*Folder, error) {
	entries, err := os.ReadDir(path)
	if err != nil {
		return nil, errors.Wrap(err, "reading the folder")
	}

	folder := &Folder{path: path}
	before := State{}
	steps := len(entries)

	if _, err := os.Stat(filepath.Join(path, publishedFolder)); err == nil {
		if folder.Published, err = ReadPublished(filepath.Join(path, publishedFolder)); err != nil {
			return nil, err
		}

		before = *folder.Published
		steps--
	}

	if steps == 0 {
		return nil, errors.Wrapf(ErrFolder, "%s holds no steps", path)
	}

	for i := range steps {
		step, err := readStep(filepath.Join(path, StepName(i)), before)
		if err != nil {
			return nil, err
		}

		folder.Steps = append(folder.Steps, step)
		before = before.after(step)
	}

	return folder, nil
}

func (s State) nextVersions() (root, targets int64) {
	if s.Root == nil {
		return 1, 1
	}

	return s.Root.Signed.Version + 1, s.Targets.Signed.Version + 1
}

func readStep(path string, before State) (Step, error) {
	var step Step

	rootVersion, targetsVersion := before.nextVersions()

	entries, err := os.ReadDir(path)
	if err != nil {
		return step, errors.Wrapf(ErrFolder, "%s", err)
	}

	for _, entry := range entries {
		switch entry.Name() {
		case fileName(metadata.ROOT, rootVersion):
			step.Root, err = readRole[metadata.RootType](path, metadata.ROOT, rootVersion)
		case fileName(metadata.TARGETS, targetsVersion):
			step.Targets, err = readRole[metadata.TargetsType](path, metadata.TARGETS, targetsVersion)
		default:
			return step, errors.Wrapf(ErrFolder, "%s should not be in %s, which follows root %d and targets %d",
				entry.Name(), path, rootVersion-1, targetsVersion-1)
		}

		if err != nil {
			return step, err
		}
	}

	if step.Targets == nil || (step.Root == nil && before.Root == nil) {
		return step, errors.Wrapf(ErrFolder, "%s needs %s, and the first step of a new repository %s",
			path, fileName(metadata.TARGETS, targetsVersion), fileName(metadata.ROOT, rootVersion))
	}

	step.Layouts, err = readLayouts(step.Targets)

	return step, errors.Wrap(err, path)
}
