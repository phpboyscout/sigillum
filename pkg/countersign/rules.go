package countersign

import (
	"regexp"
	"slices"

	"golang.org/x/mod/semver"

	"gitlab.com/phpboyscout/go/errors"
)

var (
	// name is go/signing-tuf's rule for a product.
	name      = regexp.MustCompile(`^[a-z0-9]+([.-][a-z0-9]+)*$`)
	commitID  = regexp.MustCompile(`^([0-9a-f]{40}|[0-9a-f]{64})$`)
	sha256Hex = regexp.MustCompile(`^[0-9a-f]{64}$`)
	findingID = regexp.MustCompile(`^[HML]-[1-9][0-9]{0,3}$`)
)

func first(errs ...error) error {
	for _, err := range errs {
		if err != nil {
			return err
		}
	}

	return nil
}

func check(ok bool, format string, args ...any) error {
	if ok {
		return nil
	}

	return errors.Wrapf(ErrInvalid, format, args...)
}

func each[T any](what string, items []T, rule func(T) error) error {
	for i, item := range items {
		if err := rule(item); err != nil {
			return errors.Wrapf(err, "%s %d", what, i+1)
		}
	}

	return nil
}

func oneOf[T ~string](what string, value T, allowed ...T) error {
	return check(slices.Contains(allowed, value), "%s is %q, not one of %q", what, value, allowed)
}

func named(what, value string) error {
	return check(name.MatchString(value), "%s is %q", what, value)
}

func hash(what, value string) error {
	return check(sha256Hex.MatchString(value), "%s is %q, not a sha256", what, value)
}

func commit(value string) error {
	return check(commitID.MatchString(value), "commit is %q", value)
}

func version(value string) error {
	return check(semver.Canonical("v"+value)+semver.Build("v"+value) == "v"+value, "version is %q", value)
}
