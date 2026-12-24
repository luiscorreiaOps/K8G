package cli

import (
	"encoding/json"
	"fmt"
	"io"
	"time"

	"github.com/luiscorreiaOps/K8G/internal/evidence"
	"github.com/luiscorreiaOps/K8G/internal/store"
	"github.com/spf13/cobra"
)

// storeCommand manages Evidence Vault keys; watch's --store-key-file only
// consumes an existing key and never generates one.
func storeCommand(out io.Writer) *cobra.Command {
	root := &cobra.Command{Use: "store", Short: "Manage Evidence Vault encryption keys and sealed bundles for private replay bundle storage",
		Long: `Manage the Evidence Vault, the encrypted store for the snapshots that
'k8g watch --store-dir' saves; each watch run creates its own new vault
directory. With 'watch --store-key-file', every snapshot is sealed with
AES-256-GCM and only the same key can read it back, for example with
'k8g replay --decrypt-key-file'.

'store new-key' creates a key, 'store rotate-key' re-encrypts a vault
under a new key, 'store verify' checks that every snapshot opens, and
'store prune' deletes old snapshots. watch never creates a key itself.`,
		Example: `# Create a key, then let watch seal every snapshot with it
k8g store new-key --file ~/.config/k8g-keys/vault.key
k8g watch -n shop --store-dir ~/k8g/vault-1 \
  --store-key-file ~/.config/k8g-keys/vault.key

# Check that every snapshot of that run still opens
k8g store verify --dir ~/k8g/vault-1 --key ~/.config/k8g-keys/vault.key`}
	var keyPath string
	newKey := &cobra.Command{Use: "new-key", Short: "Create a new private AES-256 key file",
		Long: `Generate a random AES-256 key for the Evidence Vault and write it to a new
file only you can read (mode 0600). The key is never printed and an
existing file is never overwritten.

Pass it to 'k8g watch --store-key-file' to encrypt snapshots, and keep a
copy somewhere safe: snapshots sealed with a lost key cannot be read.`,
		Example: `# Create a vault key
k8g store new-key --file ~/.config/k8g-keys/vault.key

# Create the next key before a rotation
k8g store new-key --file ~/.config/k8g-keys/vault-new.key`,
		Args: cobra.NoArgs, RunE: func(cmd *cobra.Command, args []string) error {
			if keyPath == "" {
				return fail(2, "new-key requires --file")
			}
			if err := store.NewVaultKey(keyPath); err != nil {
				return fail(1, "cannot create vault key: "+err.Error())
			}
			_, err := fmt.Fprintf(out, "Created private Evidence Vault key %q\n", keyPath)
			return err
		}}
	newKey.Flags().StringVar(&keyPath, "file", "", "Path of the new key file (required); must not exist, created 0600")
	root.AddCommand(newKey)

	var rotateDir, rotateOld, rotateNew string
	rotate := &cobra.Command{Use: "rotate-key", Short: "Re-encrypt every snapshot in a vault under a new key",
		Long: `Open every sealed snapshot in --dir with the old key and seal it again
with the new one, in place. If any snapshot fails, nothing is changed.

Create the new key first with 'k8g store new-key'. Afterwards, point
'watch --store-key-file' and any replay at the new key; keep the old one
until you have checked the vault with 'k8g store verify'.`,
		Example: `# Rotate a vault to a new key
k8g store new-key --file ~/.config/k8g-keys/vault-new.key
k8g store rotate-key --dir ~/k8g/vault-1 \
  --old-key ~/.config/k8g-keys/vault.key \
  --new-key ~/.config/k8g-keys/vault-new.key

# Confirm that everything opens with the new key
k8g store verify --dir ~/k8g/vault-1 --key ~/.config/k8g-keys/vault-new.key`,
		Args: cobra.NoArgs, RunE: func(cmd *cobra.Command, args []string) error {
			if rotateDir == "" || rotateOld == "" || rotateNew == "" {
				return fail(2, "rotate-key requires --dir, --old-key and --new-key")
			}
			oldKey, err := store.LoadVaultKey(rotateOld)
			if err != nil {
				return fail(1, "cannot load --old-key: "+err.Error())
			}
			newKey, err := store.LoadVaultKey(rotateNew)
			if err != nil {
				return fail(1, "cannot load --new-key: "+err.Error())
			}
			n, err := store.RotateVaultKey(rotateDir, oldKey, newKey)
			if err != nil {
				return fail(1, "rotation failed: "+err.Error())
			}
			_, err = fmt.Fprintf(out, "Rotated %d bundle(s) in %q to the new key\n", n, rotateDir)
			return err
		}}
	rotate.Flags().StringVar(&rotateDir, "dir", "", "Vault directory to re-encrypt in place (required)")
	rotate.Flags().StringVar(&rotateOld, "old-key", "", "Key file the snapshots are sealed with now (required)")
	rotate.Flags().StringVar(&rotateNew, "new-key", "", "Key file from 'k8g store new-key' to seal them with (required)")
	root.AddCommand(rotate)

	var verifyDir, verifyKey, verifyExpectCluster string
	verify := &cobra.Command{Use: "verify", Short: "Check that every snapshot in a vault opens",
		Long: `Decrypt and validate every sealed snapshot in --dir with --key, without
changing anything, and print the healthy and corrupt files as JSON.

Exit code 5 means at least one snapshot failed. With --expect-cluster, a
snapshot from another cluster also counts as corrupt, which catches a key
or directory mix-up. A cluster identity is a hash of the API server address
and CA, shown as "cluster" in any -o json output.`,
		Example: `# Verify a vault
k8g store verify --dir ~/k8g/vault-1 --key ~/.config/k8g-keys/vault.key

# Also require that every snapshot comes from one cluster
k8g store verify --dir ~/k8g/vault-1 --key ~/.config/k8g-keys/vault.key \
  --expect-cluster <cluster-identity>`,
		Args: cobra.NoArgs, RunE: func(cmd *cobra.Command, args []string) error {
			if verifyDir == "" || verifyKey == "" {
				return fail(2, "verify requires --dir and --key")
			}
			key, err := store.LoadVaultKey(verifyKey)
			if err != nil {
				return fail(1, "cannot load --key: "+err.Error())
			}
			healthy, corrupt, err := store.VerifyVault(verifyDir, key, verifyExpectCluster)
			if err != nil {
				return fail(1, "cannot verify vault: "+err.Error())
			}
			if err := json.NewEncoder(evidence.JSONWriter(out)).Encode(map[string]any{"healthy": healthy, "corrupt": corrupt}); err != nil {
				return err
			}
			if len(corrupt) > 0 {
				return fail(5, fmt.Sprintf("%d of %d bundle(s) failed verification", len(corrupt), len(healthy)+len(corrupt)))
			}
			return nil
		}}
	verify.Flags().StringVar(&verifyDir, "dir", "", "Vault directory to check (required)")
	verify.Flags().StringVar(&verifyKey, "key", "", "Key file the snapshots are sealed with (required)")
	verify.Flags().StringVar(&verifyExpectCluster, "expect-cluster", "", "Count snapshots from any other cluster as corrupt; takes the cluster identity hash")
	root.AddCommand(verify)

	var pruneDir string
	var pruneOlderThan time.Duration
	prune := &cobra.Command{Use: "prune", Short: "Delete snapshots older than a given age",
		Long: `Delete snapshot files in --dir, sealed or plain, that were last modified
longer ago than --older-than. Files are not opened first, so a corrupt
snapshot goes like any other old one; run 'k8g store verify' first if you
need to know. An incident whose snapshot was pruned can no longer export
it with 'k8g incidents export'.`,
		Example: `# Keep 30 days of snapshots
k8g store prune --dir ~/k8g/vault-1 --older-than 720h

# Keep one week
k8g store prune --dir ~/k8g/vault-1 --older-than 168h`,
		Args: cobra.NoArgs, RunE: func(cmd *cobra.Command, args []string) error {
			if pruneDir == "" || pruneOlderThan <= 0 {
				return fail(2, "prune requires --dir and a positive --older-than")
			}
			n, err := store.PruneVault(pruneDir, pruneOlderThan, time.Now())
			if err != nil {
				return fail(1, "prune failed: "+err.Error())
			}
			_, err = fmt.Fprintf(out, "Removed %d snapshot(s) older than %s from %q\n", n, pruneOlderThan, pruneDir)
			return err
		}}
	prune.Flags().StringVar(&pruneDir, "dir", "", "Vault directory to clean up (required)")
	prune.Flags().DurationVar(&pruneOlderThan, "older-than", 0, "Delete snapshots last modified longer ago than this, e.g. 720h (required)")
	root.AddCommand(prune)
	return root
}
