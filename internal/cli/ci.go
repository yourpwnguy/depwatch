package cli

import (
	"fmt"
	"os"

	"github.com/spf13/cobra"

	"github.com/yourpwnguy/depwatch/internal/domain"
)

// ciCmd runs a scan and exits non-zero when the pipeline should stop. It is
// designed for CI: stdout carries a short summary, and the process exit code
// signals the gate result.
//
// Exit codes: 2 = policy breach, 3 = incomplete scan. The partial case fails
// closed on purpose. A failed lookup means the package was never verified, and
// a security gate must never treat "unknown" as "safe" just because a registry
// was briefly unavailable.
var ciCmd = &cobra.Command{
	Use:   "ci",
	Short: "Run a scan for CI and exit non-zero on policy breach or incomplete scan",
	RunE: func(cmd *cobra.Command, args []string) error {
		a, cfg, err := buildApp()
		if err != nil {
			return err
		}
		defer a.Close()

		res, err := a.CI(cmd.Context())
		if err != nil {
			return err
		}

		breached := false
		for _, e := range res.Entries {
			if e.Status != domain.StatusSafe &&
				domain.RiskAtLeast(e.Risk, domain.RiskLevel(cfg.Thresholds.BlockCI)) {
				breached = true
				fmt.Fprintf(os.Stderr, "POLICY BREACH: %s (%s) risk=%s\n", e.PackageName, e.Registry, e.Risk)
			}
		}

		if res.Partial {
			fmt.Fprintln(os.Stderr, "ERROR: scan incomplete due to registry errors; failing closed")
		}

		if code := ciExitCode(breached, res.Partial); code != 0 {
			// Close explicitly here: os.Exit skips deferred calls, so the
			// deferred a.Close() above would never run on this path and the
			// database handle would leak.
			_ = a.Close()
			os.Exit(code)
		}
		return nil
	},
}

// ciExitCode maps the scan outcome to the process exit code: 2 for a policy
// breach, 3 for an incomplete scan, 0 for a clean pass. When both happen the
// breach code wins because it names a concrete finding. Kept pure so the
// fail-closed policy can be tested without spawning a process.
func ciExitCode(breached, partial bool) int {
	switch {
	case breached:
		return 2
	case partial:
		return 3
	default:
		return 0
	}
}
