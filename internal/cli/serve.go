package cli

import (
	"os"
	"path/filepath"

	"github.com/spf13/cobra"
	"gofscraper/internal/localweb"
)

func init() {
	var port, authPath, rulesPath string
	configDir, _ := os.UserConfigDir()
	cmd := &cobra.Command{
		Use:   "serve",
		Short: "Start loopback-only browser diagnostics",
		RunE:  func(_ *cobra.Command, _ []string) error { return localweb.Listen(port, authPath, rulesPath) },
	}
	cmd.Flags().StringVar(&port, "port", "8080", "Local port (0 chooses an available port)")
	cmd.Flags().StringVar(&authPath, "auth-file", filepath.Join(configDir, "gofscraper", "auth.json"), "Local authentication file")
	cmd.Flags().StringVar(&rulesPath, "rules-file", "", "Optional local signing-rules JSON file")
	rootCmd.AddCommand(cmd)
}
