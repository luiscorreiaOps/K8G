package reviewbudget

import (
	"context"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
)

func TestAFloodOfTokensReachesTheReviewerAtMostTheBurst(t *testing.T) {
	var b Budget
	var calls atomic.Int64
	review := func(context.Context, string) (string, error) { calls.Add(1); return "", errors.New("bad token") }
	for i := 0; i < 1000; i++ {
		_, _ = b.Review(context.Background(), review, "made-up")
	}
	if n := calls.Load(); n > reviewBurst+2 {
		t.Fatalf("1000 made-up tokens reached the reviewer %d times, want at most about %d", n, reviewBurst)
	}
}

func TestReviewsInFlightAreBounded(t *testing.T) {
	var b Budget
	release := make(chan struct{})
	var inside, peak atomic.Int64
	review := func(context.Context, string) (string, error) {
		n := inside.Add(1)
		for {
			p := peak.Load()
			if n <= p || peak.CompareAndSwap(p, n) {
				break
			}
		}
		<-release
		inside.Add(-1)
		return "id", nil
	}
	var wg sync.WaitGroup
	for i := 0; i < 30; i++ {
		wg.Add(1)
		go func() { defer wg.Done(); _, _ = b.Review(context.Background(), review, "t") }()
	}
	for inside.Load() < reviewsInFlight {
	}
	close(release)
	wg.Wait()
	if p := peak.Load(); p > reviewsInFlight {
		t.Fatalf("%d reviews ran at once, want at most %d", p, reviewsInFlight)
	}
}

// TestEveryServerReviewsTokensThroughABudget is the guard for the class:
// a server that calls its TokenReviewer directly lets unauthenticated
// callers spend the reviewer without a bound. Every call must go through
// Budget.Review.
func TestEveryServerReviewsTokensThroughABudget(t *testing.T) {
	root := filepath.Join("..", "..")
	direct := regexp.MustCompile(`TokenReviewer\(`)
	err := filepath.WalkDir(filepath.Join(root, "internal"), func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
			return err
		}
		src, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		for i, line := range strings.Split(string(src), "\n") {
			if direct.MatchString(line) {
				t.Errorf("%s:%d calls a TokenReviewer directly; use reviewbudget.Budget.Review", path, i+1)
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}
