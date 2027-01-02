// Package releasecmd is what the release commands share: where the repository and
// staging are, and how they are opened (sigillum spec 0010 D8).
package releasecmd

import (
	"context"
	"fmt"
	"io"
	"net/url"
	"os"
	"strings"
	"sync"

	"github.com/spf13/cobra"
	"github.com/theupdateframework/go-tuf/v2/metadata"
	"gocloud.dev/blob"
	"gocloud.dev/gcerrors"

	"gitlab.com/phpboyscout/go-tool-base/pkg/props"
	"gitlab.com/phpboyscout/go/errors"
	tuf "gitlab.com/phpboyscout/go/signing-tuf"
	"gitlab.com/phpboyscout/go/signing-tuf/publish"
	"gitlab.com/phpboyscout/go/signing-tuf/publish/folder"
	"gitlab.com/phpboyscout/go/signing-tuf/repo"

	"gitlab.com/phpboyscout/sigillum/internal/nextrole"
	"gitlab.com/phpboyscout/sigillum/internal/staging"
)

var (
	// ErrSetting is returned for a setting that is missing or can't be used.
	ErrSetting = errors.NewSentinel("sigillum.releasecmd.setting", "the setting can't be used")

	// ErrNothingPublished is returned for a repository with no top-level roles yet.
	ErrNothingPublished = errors.NewSentinel("sigillum.releasecmd.nothing_published", "nothing is published there")
)

// Setting is a place that a flag, a variable or the user's own config file gives.
type Setting struct {
	Flag, Key, Usage string
}

// The settings of D8. A project's config file can't set them: see Tool.Config in
// pkg/cmd/root.
var (
	Repository = Setting{"repository", "release.buckets.repository", "Bucket or folder that clients update from."}
	Staging    = Setting{"staging", "release.buckets.staging", "Bucket or folder that holds a release until it is published."}
	Root       = Setting{"root", "release.root", "File with the newest root you trust."}
)

// Variable is the environment variable that gives the setting.
func (s Setting) Variable() string {
	return "SIGILLUM_" + strings.ToUpper(strings.ReplaceAll(s.Key, ".", "_"))
}

// AddFlags adds a flag for each setting.
func AddFlags(cmd *cobra.Command, settings ...Setting) {
	for _, s := range settings {
		cmd.Flags().String(s.Flag, "", s.Usage+" Or set "+s.Variable()+", or "+s.Key+" in your own config file.")
	}
}

// Value is the setting's value. A flag wins, then the variable, then the config file.
func (s Setting) Value(p *props.Props, cmd *cobra.Command) (string, error) {
	if value, err := cmd.Flags().GetString(s.Flag); err == nil && value != "" {
		return value, nil
	}

	if value := os.Getenv(s.Variable()); value != "" {
		return value, nil
	}

	if p.Config != nil {
		if value := p.Config.View().GetString(s.Key); value != "" {
			return value, nil
		}
	}

	return "", errors.Wrapf(ErrSetting, "nothing says where it is: use --%s, %s, or %s in your own config file", s.Flag, s.Variable(), s.Key)
}

//nolint:gochecknoglobals // filled by the packages a build links in, as signing backends are
var (
	providersMu sync.RWMutex
	providers   = map[string]publish.Provider{}
)

// RegisterProvider adds a storage service, by its URL scheme. Its gocloud.dev driver has to be
// linked in as well.
func RegisterProvider(scheme string, provider publish.Provider) {
	providersMu.Lock()
	defer providersMu.Unlock()

	providers[scheme] = provider
}

// Open opens the bucket or folder that a setting names. It never makes one.
func (s Setting) Open(ctx context.Context, p *props.Props, cmd *cobra.Command) (*blob.Bucket, publish.Provider, error) {
	place, err := s.Value(p, cmd)
	if err != nil {
		return nil, nil, err
	}

	scheme, _, remote := strings.Cut(place, "://")
	if !remote {
		bucket, err := openFolder(place)

		return bucket, folder.Provider, errors.Wrapf(err, "--%s", s.Flag)
	}

	provider, ok := providerOf(scheme)
	if !ok {
		return nil, nil, errors.Wrapf(ErrSetting, "--%s: this build has no support for %s storage", s.Flag, scheme)
	}

	bucket, err := blob.OpenBucket(ctx, place)
	if err != nil {
		return nil, nil, errors.Wrapf(ErrSetting, "--%s: %s: %s", s.Flag, withoutQuery(place), err)
	}

	return bucket, provider, nil
}

func providerOf(scheme string) (publish.Provider, bool) {
	providersMu.RLock()
	defer providersMu.RUnlock()

	provider, ok := providers[scheme]

	return provider, ok
}

func openFolder(dir string) (*blob.Bucket, error) {
	info, err := os.Stat(dir)
	if err != nil {
		return nil, errors.Wrap(err, "looking for the folder")
	}

	if !info.IsDir() {
		return nil, errors.Wrapf(ErrSetting, "%s isn't a folder", dir)
	}

	return folder.Open(dir) //nolint:wrapcheck // the caller names the setting
}

func withoutQuery(place string) string {
	parsed, err := url.Parse(place)
	if err != nil {
		return "the address"
	}

	return parsed.Scheme + "://" + parsed.Host + parsed.Path
}

const (
	// outcomes is where the notary says why a change stopped (spec 0010 D6).
	outcomes   = "records/outcomes/"
	maxOutcome = 1 << 20
)

// Live is a repository that is open.
type Live struct {
	*publish.Publisher

	// Root is the one the user trusts.
	Root *metadata.Metadata[metadata.RootType]

	bucket *blob.Bucket
}

// Connect opens the repository, to be checked against the root the user trusts.
func Connect(ctx context.Context, p *props.Props, cmd *cobra.Command) (*Live, error) {
	path, err := Root.Value(p, cmd)
	if err != nil {
		return nil, err
	}

	content, err := os.ReadFile(path) //nolint:gosec // the person running it names the file
	if err != nil {
		return nil, errors.Wrapf(err, "--%s", Root.Flag)
	}

	root, err := repo.Read[metadata.RootType]("the root", content)
	if err != nil {
		return nil, errors.Wrapf(err, "--%s", Root.Flag)
	}

	bucket, provider, err := Repository.Open(ctx, p, cmd)
	if err != nil {
		return nil, err
	}

	publisher, err := publish.New(publish.Config{Bucket: bucket, Provider: provider, Root: content})
	if err != nil {
		_ = bucket.Close()

		return nil, errors.Wrap(err, "setting up the repository")
	}

	return &Live{Publisher: publisher, Root: root, bucket: bucket}, nil
}

// Close closes the repository's bucket.
func (l *Live) Close() { _ = l.bucket.Close() }

// RoleFile is a role file in the repository, published or not. It is nil if there is none.
func (l *Live) RoleFile(ctx context.Context, product string, version int64) ([]byte, error) {
	return l.file(ctx, fmt.Sprintf("%d.%s.json", version, product), tuf.MaxTargetsSize)
}

// Outcome is what the notary published about a change that it stopped, still sealed. It is nil
// if there is none. Anyone who can write to the bucket can put a file there.
func (l *Live) Outcome(ctx context.Context, role string) ([]byte, error) {
	return l.file(ctx, outcomes+role+".json", maxOutcome)
}

// file is nil if there is none. One over the limit is cut short, and then can't be read.
func (l *Live) file(ctx context.Context, name string, limit int64) ([]byte, error) {
	reader, err := l.bucket.NewReader(ctx, name, nil)
	if gcerrors.Code(err) == gcerrors.NotFound {
		return nil, nil
	}

	if err != nil {
		return nil, errors.Wrap(err, name)
	}

	defer func() { _ = reader.Close() }()

	content, err := io.ReadAll(io.LimitReader(reader, limit+1))

	return content, errors.Wrap(err, name)
}

// Product reads what clients see now, and picks out one product.
func (l *Live) Product(ctx context.Context, product string) (nextrole.Product, error) {
	published, err := l.Read(ctx)
	if err != nil {
		return nextrole.Product{}, errors.Wrap(err, "reading the repository")
	}

	return l.Find(ctx, published, product)
}

// Published opens the repository only to read one product.
func Published(ctx context.Context, p *props.Props, cmd *cobra.Command, product string) (nextrole.Product, error) {
	live, err := Connect(ctx, p, cmd)
	if err != nil {
		return nextrole.Product{}, err
	}

	defer live.Close()

	return live.Product(ctx, product)
}

// NothingPublished is ErrNothingPublished, with what to do about it.
func NothingPublished() error {
	return errors.WithHint(ErrNothingPublished,
		"The root and the top-level targets have to be published before the first release. See sigillum root.")
}

// Find picks one product out of what is published.
func (l *Live) Find(ctx context.Context, published publish.Published, product string) (nextrole.Product, error) {
	if published.Targets == nil {
		return nextrole.Product{}, NothingPublished()
	}

	targets, err := repo.Read[metadata.TargetsType]("the top-level targets", published.Targets)
	if err != nil {
		return nextrole.Product{}, errors.Wrap(err, "reading the repository")
	}

	var role *nextrole.Role

	if content, ok := published.Products[product]; ok {
		if role, err = repo.Read[metadata.TargetsType](product, content); err != nil {
			return nextrole.Product{}, errors.Wrap(err, "reading the repository")
		}
	}

	found, err := nextrole.Find(targets, role, product)
	if err != nil {
		return nextrole.Product{}, err //nolint:wrapcheck // names the product already
	}

	first := found.Number

	if found.Number, err = published.NextVersion(ctx, product); err != nil {
		return nextrole.Product{}, errors.Wrap(err, "numbering the role")
	}

	found.Unfinished = map[int64]string{}

	for version := first; version < found.Number; version++ {
		content, err := l.RoleFile(ctx, product, version)
		if err != nil {
			return nextrole.Product{}, err
		}

		if hash := complete(content, found); hash != "" {
			found.Unfinished[version] = hash
		}
	}

	return found, nil
}

// complete is the hash of the role in content, or nothing if it lacks a signature. Anyone who can
// write to the bucket can put a file there.
func complete(content []byte, product nextrole.Product) string {
	role, err := repo.Read[metadata.TargetsType](product.Layout.Product, content)
	if err != nil || repo.CheckProductSignatures(product.Targets, role, product.Layout) != nil {
		return ""
	}

	hash, err := staging.Name(role)
	if err != nil {
		return ""
	}

	return hash
}
