package cli

import (
	"os"
	"path/filepath"

	"github.com/spf13/cobra"
	"gofscraper/internal/localweb"
)

func init() {
	var authPath, rulesPath, allowPath string
	configDir, _ := os.UserConfigDir()
	cmd := &cobra.Command{Use: "zap-sign", Short: "Sign an allowlisted chat GET offline for a ZAP processor", Args: cobra.NoArgs,
		RunE: func(_ *cobra.Command, _ []string) error {
			return localweb.SignZAP(authPath, rulesPath, allowPath, os.Stdin, os.Stdout)
		},
	}
	cmd.Flags().StringVar(&authPath, "auth-file", filepath.Join(configDir, "gofscraper", "auth.json"), "Local unpaid-account auth file")
	cmd.Flags().StringVar(&rulesPath, "rules-file", "", "Optional local signing rules")
	cmd.Flags().StringVar(&allowPath, "allowlist", "", "JSON file of exact authorized request URLs (required)")
	_ = cmd.MarkFlagRequired("allowlist")
	rootCmd.AddCommand(cmd)
}
