package cli

import (
	"encoding/json"
	"fmt"
	"io"
	"time"

	"github.com/luiscorreiaOps/K8G/internal/store"
	"github.com/spf13/cobra"
)

// storeCommand groups Evidence Vault key management -- separate from
// `watch`'s own --store-dir/--store-key-file flags, which only ever
// consume an already-existing key file, never generate one implicitly.
func storeCommand(out io.Writer) *cobra.Command {
	root := &cobra.Command{Use: "store", Short: "Manage Evidence Vault encryption keys and sealed bundles for private replay bundle storage"}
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

	var rotateDir, rotateOld, rotateNew string
	rotate := &cobra.Command{Use: "rotate-key", Short: "Re-encrypt every sealed bundle in a vault directory under a NEW key; aborts untouched on any failure", Args: cobra.NoArgs, RunE: func(cmd *cobra.Command, args []string) error {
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
	rotate.Flags().StringVar(&rotateDir, "dir", "", "Vault directory to rotate in place")
	rotate.Flags().StringVar(&rotateOld, "old-key", "", "Current vault key file")
	rotate.Flags().StringVar(&rotateNew, "new-key", "", "New vault key file (see 'store new-key')")
	root.AddCommand(rotate)

	var verifyDir, verifyKey, verifyExpectCluster string
	verify := &cobra.Command{Use: "verify", Short: "Decrypt and validate every sealed bundle in a vault directory without modifying anything", Args: cobra.NoArgs, RunE: func(cmd *cobra.Command, args []string) error {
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
		if err := json.NewEncoder(out).Encode(map[string]any{"healthy": healthy, "corrupt": corrupt}); err != nil {
			return err
		}
		if len(corrupt) > 0 {
			return fail(5, fmt.Sprintf("%d of %d bundle(s) failed verification", len(corrupt), len(healthy)+len(corrupt)))
		}
		return nil
	}}
	verify.Flags().StringVar(&verifyDir, "dir", "", "Vault directory to verify")
	verify.Flags().StringVar(&verifyKey, "key", "", "Vault key file")
	verify.Flags().StringVar(&verifyExpectCluster, "expect-cluster", "", "Reject (as corrupt, not healthy) any bundle whose own Cluster does not match this -- catches a key pointed at the wrong directory; empty verifies without this extra scope check")
	root.AddCommand(verify)

	var pruneDir string
	var pruneOlderThan time.Duration
	prune := &cobra.Command{Use: "prune", Short: "Delete vault snapshot files older than --older-than; retention cleanup only, run 'verify' first if distinguishing old from corrupt matters", Args: cobra.NoArgs, RunE: func(cmd *cobra.Command, args []string) error {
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
	prune.Flags().StringVar(&pruneDir, "dir", "", "Vault directory to prune")
	prune.Flags().DurationVar(&pruneOlderThan, "older-than", 0, "Remove snapshots whose modification time is older than this")
	root.AddCommand(prune)
	return root
}
