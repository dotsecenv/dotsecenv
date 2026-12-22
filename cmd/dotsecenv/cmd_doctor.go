package main

import (
	"os"

	clilib "github.com/dotsecenv/dotsecenv/internal/cli"
	"github.com/spf13/cobra"
)

// doctor flags (top-level alias for `vault doctor`)
var doctorJSON bool
var doctorFix bool

// doctorCmd is a top-level alias for `dotsecenv vault doctor`, following the
// `brew doctor` / `flutter doctor` convention.
var doctorCmd = &cobra.Command{
	Use:   "doctor",
	Short: "Run health checks on vaults and environment (alias for 'vault doctor')",
	Long: `Run health checks on vaults and the GPG environment.

This is a top-level alias for 'dotsecenv vault doctor'.

Checks performed:
  - GPG agent availability
  - Crypto module (GOFIPS140 build setting, module version, FIPS mode)
  - Vault format version
  - Legacy RSA identities (warning only; owners replace their keys)
  - Vault fragmentation (defragments if needed)

In CI environments (CI=true, GITHUB_ACTIONS, GITLAB_CI, etc.),
interactive prompts are automatically skipped to avoid blocking
pipelines.

Use -v to target a specific vault for checks.

Options:
  --json  Output as JSON
  --fix   Auto-fix issues without prompting

Exit codes:
  0   Nothing needs attention, or every requested fix succeeded
  10  Changes found but not applied; the output shows the command to apply them
  3   A vault check or fix failed
  4   gpg-agent is not available`,
	Args: cobra.NoArgs,
	Run: func(cmd *cobra.Command, args []string) {
		vaultPath, fromIndex, parseErr := parseVaultSpecScoped()
		if parseErr != nil {
			os.Exit(int(clilib.PrintError(os.Stderr, clilib.NewError(parseErr.Error(), clilib.ExitGeneralError))))
		}

		cli, err := createCLIWith(clilib.NewCLIReportingVaults)
		if err != nil {
			os.Exit(int(clilib.PrintError(os.Stderr, err)))
		}
		defer func() { _ = cli.Close() }()

		exitErr := cli.VaultDoctor(doctorJSON, doctorFix, vaultPath, fromIndex)
		exitWithError(exitErr)
	},
}

func init() {
	doctorCmd.Flags().BoolVar(&doctorJSON, "json", false, "Output as JSON")
	doctorCmd.Flags().BoolVar(&doctorFix, "fix", false, "Auto-fix issues without prompting")
}
