package revoke

import (
	"bufio"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"gitlab.com/phpboyscout/go/errors"

	"gitlab.com/phpboyscout/sigillum/internal/revoke"
)

func screen(plan revoke.Plan, req revoke.Request, authority, previousAuthority string) string {
	var b strings.Builder

	writeHeader(&b, plan, req, authority, previousAuthority)
	writeNew(&b, plan)

	for _, id := range plan.Held {
		fmt.Fprintf(&b, "\nWarning: the previous list already revokes %s. Its date stays as it was.\n", id)
	}

	if req.Previous != nil {
		fmt.Fprintf(&b, "\nCarried over: %s, %s, %s\n", count(len(plan.Carried.Keys), "key"),
			count(len(plan.Carried.Builds), "build"), count(len(plan.Carried.HostVersions), "host version"))
	}

	b.WriteByte('\n')
	writeChecks(&b, plan)
	fmt.Fprintf(&b, "Type %s to sign, or anything else to stop: ", req.Tool)

	return b.String()
}

func writeHeader(b *strings.Builder, plan revoke.Plan, req revoke.Request, authority, previousAuthority string) {
	if req.Previous == nil {
		fmt.Fprintf(b, "FIRST LIST for %s: use this only if %s has never published one\n", req.Tool, req.Tool)
	} else {
		fmt.Fprintf(b, "Revocation list for %s, epoch %d\n", req.Tool, plan.List.Epoch)
		fmt.Fprintf(b, "Previous list: epoch %d, issued %s", req.Previous.Epoch, req.Previous.IssuedAt.UTC().Format(time.DateOnly))

		if req.Previous.Tool != req.Tool {
			fmt.Fprintf(b, ", for the old name %s", printable(req.Previous.Tool))
		}

		b.WriteByte('\n')
	}

	if req.NewAuthority {
		fmt.Fprintf(b, "Previous authority %s\n", printable(strings.TrimSpace(previousAuthority)))
	}

	fmt.Fprintf(b, "Signing with authority %s\n", authority)

	if plan.Adds() && !req.Since.Equal(req.Now) {
		fmt.Fprintf(b, "Dated %s for users\n", req.Since.Format(time.RFC3339))
	}
}

func writeNew(b *strings.Builder, plan revoke.Plan) {
	if !plan.Adds() {
		b.WriteString("\nNew in this list: nothing\n")

		return
	}

	var added []string

	for _, part := range []struct {
		n    int
		noun string
	}{{len(plan.Keys), "key"}, {len(plan.Builds), "build"}, {len(plan.HostVersions), "host version"}} {
		if part.n > 0 {
			added = append(added, count(part.n, part.noun))
		}
	}

	fmt.Fprintf(b, "\nNew in this list: %s\n", strings.Join(added, ", "))

	for _, k := range plan.Keys {
		fmt.Fprintf(b, "  key           %s\n                %s\n                %s\n", printable(k.Owner), printable(k.Path), k.Fingerprint)
	}

	for _, build := range plan.Builds {
		platform, path := build.Platform, printable(build.Path)
		if build.Path == "" {
			platform, path = "build", "not checked against a file"
		}

		fmt.Fprintf(b, "  %-13s %s\n                %s\n", platform, path, build.Digest)
	}

	for _, v := range plan.HostVersions {
		fmt.Fprintf(b, "  %-13s %s\n", "host version", v)
	}
}

func writeChecks(b *strings.Builder, plan revoke.Plan) {
	if !plan.Adds() {
		return
	}

	b.WriteString("A revoke can't be undone. To bring a plugin back you must release a new build.\n")

	if len(plan.Keys) > 0 {
		b.WriteString("Every plugin a revoked key signed stops. Is it the key that signed the bad plugin?\n")
	}

	if len(plan.Builds) > 0 {
		b.WriteString("Are these files from the bad version, and only that one?\n")
	}

	if len(plan.HostVersions) > 0 {
		b.WriteString("Everyone on a revoked host version loses their plugins until they update.\n")
	}
}

func count(n int, noun string) string {
	if n == 1 {
		return "1 " + noun
	}

	return fmt.Sprintf("%d %ss", n, noun)
}

// confirm shows text and returns nil only when the operator types want.
func confirm(cmd *cobra.Command, text, want string) error {
	if _, err := io.WriteString(cmd.OutOrStdout(), text); err != nil {
		return errors.Wrap(err, "showing the list")
	}

	answer := make(chan string, 1)

	// An interrupt only cancels the context, and a read can't be cancelled.
	go func() {
		line, err := bufio.NewReader(cmd.InOrStdin()).ReadString('\n')
		if err != nil {
			line = ""
		}

		answer <- strings.TrimSpace(line)
	}()

	select {
	case <-cmd.Context().Done():
		return errors.Wrap(cmd.Context().Err(), "stopped; nothing was signed")
	case got := <-answer:
		if got != want {
			return errors.Newf("stopped, because the answer was not %q; nothing was signed", want)
		}

		return nil
	}
}
