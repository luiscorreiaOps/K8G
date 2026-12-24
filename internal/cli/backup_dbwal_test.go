package cli

import (
	"database/sql"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/luiscorreiaOps/K8G/internal/backup"
)

// staleWALDatabase leaves at path a database whose rows (table stale)
// are only in its -wal, as a process that was killed would.
func staleWALDatabase(t *testing.T, path string) {
	t.Helper()
	work := filepath.Join(t.TempDir(), "w.db")
	db, err := sql.Open("sqlite", work+"?_pragma=journal_mode(WAL)&_pragma=wal_autocheckpoint(0)")
	if err != nil {
		t.Fatal(err)
	}
	db.SetMaxOpenConns(1)
	for _, q := range []string{"CREATE TABLE stale(v TEXT)", "INSERT INTO stale VALUES ('old row')"} {
		if _, err := db.Exec(q); err != nil {
			t.Fatal(err)
		}
	}
	// Copy the files while the connection is open: the row is in -wal.
	for _, side := range []string{"", "-wal", "-shm"} {
		raw, err := os.ReadFile(work + side)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path+side, raw, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if st, _ := os.Stat(path + "-wal"); st == nil || st.Size() == 0 {
		t.Fatal("fixture: no -wal")
	}
	_ = db.Close()
}

func hasTable(t *testing.T, path, table string) bool {
	t.Helper()
	db, err := sql.Open("sqlite", "file:"+path+"?mode=ro")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	var n int
	if err := db.QueryRow("SELECT count(*) FROM sqlite_master WHERE name = ?", table).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n > 0
}

func dbArchive(t *testing.T, origin string) string {
	t.Helper()
	return hostileArchive(t, backup.File{Entry: backup.Entry{Kind: backup.KindDB, Name: "db/incidents.db", Origin: origin}, Data: sqliteWithKey(t)})
}

// TestImportMovesAStaleWALAsideWithTheOldDatabase: a -wal and -shm left
// beside the target need --replace and go with the .bak copy, so the
// restored database shows the backup's rows, not the old WAL's, and the
// .bak still opens with its own WAL.
func TestImportMovesAStaleWALAsideWithTheOldDatabase(t *testing.T) {
	for _, withMain := range []bool{true, false} {
		h := newBackupHome(t)
		target := filepath.Join(h.home, ".config", "k8g", "incidents.db")
		staleWALDatabase(t, target)
		if !withMain {
			// Only the -wal and -shm are left: still not a fresh create.
			if err := os.Remove(target); err != nil {
				t.Fatal(err)
			}
		}
		archive := dbArchive(t, "~/.config/k8g/incidents.db")
		code, out, errOut := runK8G(t, "config", "import", archive)
		if code != 1 || !strings.Contains(out, "moves aside incidents.db-wal") || !strings.Contains(errOut, "--replace") {
			t.Fatalf("without --replace: %d %s %s", code, out, errOut)
		}
		code, out, errOut = runK8G(t, "config", "import", archive, "--replace")
		if code != 0 {
			t.Fatalf("--replace: %d %s %s", code, out, errOut)
		}
		for _, side := range []string{"-wal", "-shm"} {
			if _, err := os.Lstat(target + side); err == nil {
				t.Fatalf("%s left beside the restored database", side)
			}
		}
		if hasTable(t, target, "stale") || !hasAnyTable(t, target) {
			t.Fatal("the restored database shows the old WAL's rows")
		}
		wals, _ := filepath.Glob(target + ".bak-*-wal")
		if len(wals) != 1 {
			t.Fatalf("the old -wal was not kept with the .bak: %v", wals)
		}
		if withMain && !hasTable(t, strings.TrimSuffix(wals[0], "-wal"), "stale") {
			t.Fatal("the .bak copy does not open with its own WAL")
		}
	}
}

func hasAnyTable(t *testing.T, path string) bool {
	t.Helper()
	db, err := sql.Open("sqlite", "file:"+path+"?mode=ro")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	var n int
	_ = db.QueryRow("SELECT count(*) FROM sqlite_master").Scan(&n)
	return n > 0
}

// TestImportRefusesADatabaseInUse: a database another process has open
// is never replaced.
func TestImportRefusesADatabaseInUse(t *testing.T) {
	if os.Getenv("K8G_TEST_HOLD_DB") != "" {
		return
	}
	h := newBackupHome(t)
	target := filepath.Join(h.home, ".config", "k8g", "incidents.db")
	if err := os.MkdirAll(filepath.Dir(target), 0o700); err != nil {
		t.Fatal(err)
	}
	ready := filepath.Join(t.TempDir(), "ready")
	cmd := exec.Command(os.Args[0], "-test.run=^TestHelperHoldsADatabase$")
	cmd.Env = append(os.Environ(), "K8G_TEST_HOLD_DB="+target, "K8G_TEST_HOLD_READY="+ready)
	stdin, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { stdin.Close(); _ = cmd.Wait() })
	deadline := time.Now().Add(20 * time.Second)
	for {
		if _, err := os.Stat(ready); err == nil {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("the helper did not open the database")
		}
		time.Sleep(20 * time.Millisecond)
	}
	before, _ := os.ReadFile(target)
	code, out, errOut := runK8G(t, "config", "import", dbArchive(t, "~/.config/k8g/incidents.db"), "--replace")
	if code != 1 || !strings.Contains(errOut, "open in another process") {
		t.Fatalf("%d %s %s", code, out, errOut)
	}
	if after, _ := os.ReadFile(target); string(after) != string(before) {
		t.Fatal("a database in use was replaced")
	}
	if _, err := os.Lstat(target + "-wal"); err != nil {
		t.Fatal("the -wal of a database in use was moved")
	}
}

// TestHelperHoldsADatabase runs only as TestImportRefusesADatabaseInUse's
// child: it keeps a database open until its stdin closes.
func TestHelperHoldsADatabase(t *testing.T) {
	path := os.Getenv("K8G_TEST_HOLD_DB")
	if path == "" {
		t.Skip("helper process only")
	}
	db, err := sql.Open("sqlite", path+"?_pragma=journal_mode(WAL)&_pragma=wal_autocheckpoint(0)")
	if err != nil {
		t.Fatal(err)
	}
	db.SetMaxOpenConns(1)
	for _, q := range []string{"CREATE TABLE held(v TEXT)", "INSERT INTO held VALUES ('x')"} {
		if _, err := db.Exec(q); err != nil {
			t.Fatal(err)
		}
	}
	tx, err := db.Begin()
	if err != nil {
		t.Fatal(err)
	}
	var n int
	_ = tx.QueryRow("SELECT count(*) FROM held").Scan(&n)
	if err := os.WriteFile(os.Getenv("K8G_TEST_HOLD_READY"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 1)
	_, _ = os.Stdin.Read(buf)
	_ = tx.Rollback()
	_ = db.Close()
}
