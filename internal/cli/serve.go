package cli

import (
	"os"
	"path/filepath"

	"github.com/spf13/cobra"
	"gofscraper/internal/localweb"
)

func init() {
	var port, authPath, rulesPath, expoAddress, expoHost, tlsCert, tlsKey, expoOrigin string
	configDir, _ := os.UserConfigDir()
	cmd := &cobra.Command{
		Use:   "serve",
		Short: "Start local browser or Expo diagnostics",
		RunE: func(_ *cobra.Command, _ []string) error {
			if expoAddress != "" {
				return localweb.ListenExpo(expoAddress, expoHost, tlsCert, tlsKey, expoOrigin, authPath, rulesPath)
			}
			return localweb.Listen(port, authPath, rulesPath)
		},
	}
	cmd.Flags().StringVar(&port, "port", "8080", "Local port (0 chooses an available port)")
	cmd.Flags().StringVar(&authPath, "auth-file", filepath.Join(configDir, "gofscraper", "auth.json"), "Local authentication file")
	cmd.Flags().StringVar(&rulesPath, "rules-file", "", "Optional local signing-rules JSON file")
	cmd.Flags().StringVar(&expoAddress, "expo-address", "", "Opt in to Expo API on a private IP and port")
	cmd.Flags().StringVar(&expoHost, "expo-host", "", "Advertised DNS name (must match TLS certificate); defaults to bind IP")
	cmd.Flags().StringVar(&tlsCert, "tls-cert", "", "TLS certificate for Expo mode")
	cmd.Flags().StringVar(&tlsKey, "tls-key", "", "TLS private key for Expo mode")
	cmd.Flags().StringVar(&expoOrigin, "expo-origin", "", "Exact HTTPS origin of the Snack web preview; omit for native-only")
	rootCmd.AddCommand(cmd)
}
