// Package releasecmd is what the release commands share: where the repository and
// staging are, and how they are opened (sigillum spec 0010 D8).
package releasecmd

import (
	"context"
	"net/url"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/spf13/cobra"
	"github.com/theupdateframework/go-tuf/v2/metadata"
	"gocloud.dev/blob"

	"gitlab.com/phpboyscout/go-tool-base/pkg/props"
	"gitlab.com/phpboyscout/go/errors"
	"gitlab.com/phpboyscout/go/signing-tuf/publish"
	"gitlab.com/phpboyscout/go/signing-tuf/publish/folder"
	"gitlab.com/phpboyscout/go/signing-tuf/repo"

	"gitlab.com/phpboyscout/sigillum/internal/nextrole"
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

// Published reads what clients see now, checked against the root you trust, and picks
// out one product.
func Published(ctx context.Context, p *props.Props, cmd *cobra.Command, product string, now time.Time) (nextrole.Product, error) {
	path, err := Root.Value(p, cmd)
	if err != nil {
		return nextrole.Product{}, err
	}

	root, err := os.ReadFile(path) //nolint:gosec // the person running it names the file
	if err != nil {
		return nextrole.Product{}, errors.Wrapf(err, "--%s", Root.Flag)
	}

	bucket, provider, err := Repository.Open(ctx, p, cmd)
	if err != nil {
		return nextrole.Product{}, err
	}

	defer func() { _ = bucket.Close() }()

	publisher, err := publish.New(publish.Config{
		Bucket: bucket, Provider: provider, Root: root, Now: func() time.Time { return now },
	})
	if err != nil {
		return nextrole.Product{}, errors.Wrap(err, "setting up the repository")
	}

	published, err := publisher.Read(ctx)
	if err != nil {
		return nextrole.Product{}, errors.Wrap(err, "reading the repository")
	}

	return find(published, product)
}

func find(published publish.Published, product string) (nextrole.Product, error) {
	if published.Targets == nil {
		return nextrole.Product{}, errors.WithHint(ErrNothingPublished,
			"The root and the top-level targets have to be published before the first release. See sigillum root.")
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

	return nextrole.Find(targets, role, product) //nolint:wrapcheck // names the product already
}
