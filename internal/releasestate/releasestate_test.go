package releasestate_test

import (
	"testing"
	"time"

	"github.com/stretchr/testify/assert"

	"gitlab.com/phpboyscout/sigillum/internal/releasestate"
)

func TestUntil(t *testing.T) {
	t.Parallel()

	now := time.Date(2027, 1, 2, 12, 0, 0, 0, time.UTC)

	for want, left := range map[string]time.Duration{
		"expires in 61 days":             61*24*time.Hour + time.Hour,
		"expires in 1 day":               47 * time.Hour,
		"expires in 23 hours":            24*time.Hour - time.Second,
		"expires in 59 minutes":          time.Hour - time.Second,
		"expires in less than a minute":  time.Second,
		"EXPIRED less than a minute ago": 0,
		"EXPIRED 3 days ago":             -73 * time.Hour,
	} {
		assert.Equal(t, want, releasestate.Until(now.Add(left), now))
	}
}
