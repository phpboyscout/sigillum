package ceremony

import (
	"crypto"
	"slices"
	"time"

	"github.com/theupdateframework/go-tuf/v2/metadata"

	"gitlab.com/phpboyscout/go/errors"
	tuf "gitlab.com/phpboyscout/go/signing-tuf"
	"gitlab.com/phpboyscout/go/signing-tuf/repo"
	"gitlab.com/phpboyscout/go/signing-tuf/signer"
)

// File is one file of a step, and what its signatures amount to.
type File struct {
	Step int
	Role string
	// Needs lists the sets of keys that must each have signed enough. A new root needs
	// the keyholders of the root before it as well as its own.
	Needs []Need
}

// Need is one set of keys, and how many of them have to sign.
type Need struct {
	// By is the version of the root that lists the keys.
	By              int64
	Needed          int
	Signed, Missing []string
}

// Complete reports whether the file has the signatures it needs.
func (f File) Complete() bool {
	return !slices.ContainsFunc(f.Needs, func(n Need) bool { return len(n.Signed) < n.Needed })
}

func need(name string, role any, by *root) Need {
	holders := by.Signed.Roles[name]
	out := Need{By: by.Signed.Version, Needed: holders.Threshold}

	for _, id := range holders.KeyIDs {
		if signedBy(name, role, id, by.Signed.Keys[id]) {
			out.Signed = append(out.Signed, id)
		} else {
			out.Missing = append(out.Missing, id)
		}
	}

	return out
}

// Check makes every check that can be made before the last signature, and says what
// each file still needs.
func (f *Folder) Check(now time.Time) ([]File, error) {
	var out []File

	err := f.each(func(i int, before, after State) error {
		files, err := checkStep(i, before, after, f.Steps[i], now)
		out = append(out, files...)

		// A machine with no network has nothing to set its clock by.
		if errors.Is(err, tuf.ErrLifetimeTooLong) {
			return errors.WithHint(err, "If these files were prepared on another machine, this one's clock may be behind. It says "+
				now.Format(time.RFC1123)+".")
		}

		return err
	})

	return out, err
}

// each calls fn with what is in force before and after each step.
func (f *Folder) each(fn func(i int, before, after State) error) error {
	before := State{}
	if f.Published != nil {
		before = *f.Published
	}

	for i, step := range f.Steps {
		after := before.after(step)
		if err := fn(i, before, after); err != nil {
			return errors.Wrap(err, StepName(i))
		}

		before = after
	}

	return nil
}

func checkStep(i int, before, after State, step Step, now time.Time) ([]File, error) {
	if err := repo.CheckTargets(after.Targets, after.Layouts, now); err != nil {
		return nil, err //nolint:wrapcheck // the library names the rule
	}

	if step.Root != nil {
		if err := checkRootAlone(step.Root, now); err != nil {
			return nil, err
		}
	}

	if err := checkShape(before, after); err != nil {
		return nil, err
	}

	targetsFile := File{Step: i, Role: metadata.TARGETS, Needs: []Need{need(metadata.TARGETS, after.Targets, after.Root)}}
	if step.Root == nil {
		return []File{targetsFile}, nil
	}

	rootFile := File{Step: i, Role: metadata.ROOT, Needs: []Need{need(metadata.ROOT, step.Root, step.Root)}}
	if before.Root != nil {
		rootFile.Needs = append(rootFile.Needs, need(metadata.ROOT, step.Root, before.Root))
	}

	return []File{targetsFile, rootFile}, nil
}

// checkRootAlone asks the library about a first root, because it checks a later one
// only once the targets role is signed. SignRoot then makes the whole check.
func checkRootAlone(root *root, now time.Time) error {
	first := *root
	first.Signed.Version = 1

	return repo.CheckRoot(&first, repo.RootInput{}, now) //nolint:wrapcheck // the library names the rule
}

func rootInput(before, after State) repo.RootInput {
	if before.Root == nil {
		return repo.RootInput{}
	}

	return repo.RootInput{Previous: before.Root, Targets: after.Targets, Layouts: after.Layouts}
}

// Result is what Sign did with a key.
type Result struct {
	KeyID string
	// Signed are the files that the key has now signed.
	Signed []File
	// Already are those that it had signed before.
	Already []File
	// Waiting are the roots it can't sign until their targets have every signature.
	Waiting []File
}

// Sign adds key's signature to every file that lists it, and saves the folder.
func (f *Folder) Sign(key crypto.Signer, now time.Time) (Result, error) {
	files, err := f.Check(now)
	if err != nil {
		return Result{}, err
	}

	public, err := metadata.KeyFromPublicKey(key.Public())
	if err != nil {
		return Result{}, errors.Wrap(err, "reading the key")
	}

	result := Result{}
	if result.KeyID, err = public.ID(); err != nil {
		return Result{}, errors.Wrap(err, "naming the key")
	}

	for _, file := range files {
		if err := f.signFile(file, key, &result, now); err != nil {
			return Result{}, errors.Wrapf(err, "%s: %s", StepName(file.Step), file.Role)
		}
	}

	if len(result.Signed)+len(result.Already)+len(result.Waiting) == 0 {
		return Result{}, errors.Wrapf(ErrNotListed, "%s", result.KeyID)
	}

	if len(result.Signed) == 0 {
		return result, nil
	}

	return result, f.save()
}

func (f *Folder) signFile(file File, key crypto.Signer, result *Result, now time.Time) error {
	listed := slices.ContainsFunc(file.Needs, func(n Need) bool { return slices.Contains(slices.Concat(n.Signed, n.Missing), result.KeyID) })
	missing := slices.ContainsFunc(file.Needs, func(n Need) bool { return slices.Contains(n.Missing, result.KeyID) })

	switch {
	case !listed:
		return nil
	case !missing:
		result.Already = append(result.Already, file)

		return nil
	}

	signer, err := signer.New(key)
	if err != nil {
		return err //nolint:wrapcheck // the caller names the file
	}

	return f.each(func(i int, before, after State) error {
		if i != file.Step {
			return nil
		}

		if file.Role == metadata.TARGETS {
			result.Signed = append(result.Signed, file)

			return repo.SignTargets(after.Targets, after.Layouts, signer, now) //nolint:wrapcheck // the caller names the file
		}

		// This key may just have given the targets their last signature.
		if n := need(metadata.TARGETS, after.Targets, after.Root); len(n.Signed) < n.Needed {
			result.Waiting = append(result.Waiting, file)

			return nil
		}

		result.Signed = append(result.Signed, file)

		return repo.SignRoot(after.Root, rootInput(before, after), signer, now) //nolint:wrapcheck // the caller names the file
	})
}
