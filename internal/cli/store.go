package cli

import (
	"fmt"
	"io"

	"github.com/luiscorreiaOps/K8G/internal/store"
	"github.com/spf13/cobra"
)

// storeCommand groups Evidence Vault key management -- separate from
// `watch`'s own --store-dir/--store-key-file flags, which only ever
// consume an already-existing key file, never generate one implicitly.
func storeCommand(out io.Writer) *cobra.Command {
	root := &cobra.Command{Use: "store", Short: "Manage Evidence Vault encryption keys for private replay bundle storage"}
	var keyPath string
	newKey := &cobra.Command{Use: "new-key", Short: "Generate a new private AES-256 Evidence Vault key file (never overwrites an existing one)", Args: cobra.NoArgs, RunE: func(cmd *cobra.Command, args []string) error {
		if keyPath == "" {
			return fail(2, "new-key requires --file")
		}
		if err := store.NewVaultKey(keyPath); err != nil {
			return fail(1, "cannot create vault key: "+err.Error())
		}
		_, err := fmt.Fprintf(out, "Created private Evidence Vault key %q\n", keyPath)
		return err
	}}
	newKey.Flags().StringVar(&keyPath, "file", "", "New key file (0600), never overwritten")
	root.AddCommand(newKey)
	return root
}
