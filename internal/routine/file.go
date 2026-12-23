package routine

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"time"
)

// SchemaVersion is the only accepted routines file version.
const SchemaVersion = "k8g.io/routines/v1alpha1"

// MaxAge is how long a learned file is used; an older one is stale, since
// routines change (a new shift, a moved batch job).
const MaxAge = 45 * 24 * time.Hour

const maxFileBytes = 1 << 20

// File is a learned routines file.
type File struct {
	SchemaVersion string    `json:"schemaVersion"`
	TimeZone      string    `json:"timeZone"`
	LearnedAt     time.Time `json:"learnedAt"`
	From          time.Time `json:"from"`
	To            time.Time `json:"to"`
	Series        []Series  `json:"series"`
}

// Location is the file's time zone. Only a named zone (an IANA name or
// UTC) is one: "Local" would be the reader's zone, not the zone the file
// was learned in, and time.LoadLocation reads "" as UTC.
func (f File) Location() (*time.Location, error) {
	if f.TimeZone == "" || f.TimeZone == "Local" {
		return nil, fmt.Errorf("time zone %q is not a named time zone", f.TimeZone)
	}
	return time.LoadLocation(f.TimeZone)
}

// Find returns the named series.
func (f File) Find(name string) (Series, bool) {
	for _, s := range f.Series {
		if s.Name == name {
			return s, true
		}
	}
	return Series{}, false
}

// Stale reports whether the file is older than MaxAge at now.
func (f File) Stale(now time.Time) bool { return now.Sub(f.LearnedAt) > MaxAge }

// Save writes f to a new file readable only by its owner; an existing
// file is never overwritten.
func Save(path string, f File) error {
	raw, err := json.MarshalIndent(f, "", "  ")
	if err != nil {
		return err
	}
	out, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	if _, err := out.Write(append(raw, '\n')); err != nil {
		_ = out.Close()
		return err
	}
	return out.Close()
}

// Load reads and validates a routines file. It must be a regular file not
// writable by group or others. Whether a bucket is a routine is recomputed
// from its counts, so an edited file cannot declare a routine the data did
// not show.
func Load(path string) (File, error) {
	var f File
	st, err := os.Lstat(path)
	if err != nil {
		return f, err
	}
	if !st.Mode().IsRegular() {
		return f, errors.New("routines file must be a regular file, not a symlink")
	}
	if st.Mode().Perm()&0o022 != 0 {
		return f, errors.New("routines file must not be writable by group or others")
	}
	in, err := os.Open(path)
	if err != nil {
		return f, err
	}
	defer in.Close()
	if opened, err := in.Stat(); err != nil || !os.SameFile(st, opened) {
		return f, errors.New("routines file changed while it was being opened")
	}
	raw, err := io.ReadAll(io.LimitReader(in, maxFileBytes+1))
	if err != nil {
		return f, err
	}
	if len(raw) > maxFileBytes {
		return f, fmt.Errorf("routines file is larger than %d bytes", maxFileBytes)
	}
	return Parse(raw)
}

// Parse decodes and validates a routines file's content.
func Parse(raw []byte) (File, error) {
	var f File
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&f); err != nil {
		return f, fmt.Errorf("routines file is not valid %s JSON: %w", SchemaVersion, err)
	}
	if dec.More() {
		return f, errors.New("routines file has data after its JSON object")
	}
	if f.SchemaVersion != SchemaVersion {
		return f, fmt.Errorf("routines file schemaVersion must be %q", SchemaVersion)
	}
	if _, err := f.Location(); err != nil {
		return f, errors.New("timeZone must be an IANA time zone such as America/Sao_Paulo, or UTC")
	}
	if f.LearnedAt.IsZero() || !f.From.Before(f.To) || f.To.After(f.LearnedAt.Add(time.Hour)) {
		return f, errors.New("learnedAt, from and to must be set, from before to, and to not after learnedAt")
	}
	if len(f.Series) == 0 || len(f.Series) > MaxSeries {
		return f, fmt.Errorf("routines file must have 1 to %d series", MaxSeries)
	}
	names := map[string]bool{}
	for i := range f.Series {
		s := &f.Series[i]
		if !namePattern.MatchString(s.Name) || names[s.Name] {
			return f, fmt.Errorf("series %d: invalid or duplicate name", i+1)
		}
		names[s.Name] = true
		if len(s.Explains) > MaxExplains {
			return f, fmt.Errorf("series %s: at most %d explains", s.Name, MaxExplains)
		}
		for _, e := range s.Explains {
			if !ExplainsPattern.MatchString(e) {
				return f, fmt.Errorf("series %s: invalid explains %q", s.Name, e)
			}
		}
		if !finite(s.Quiet) || !finite(s.Noise) || s.Noise <= 0 || len(s.Buckets) > 48 {
			return f, fmt.Errorf("series %s: invalid statistics", s.Name)
		}
		seen := map[[2]any]bool{}
		for j := range s.Buckets {
			b := &s.Buckets[j]
			k := [2]any{b.Class, b.Hour}
			if (b.Class != Workday && b.Class != Weekend) || b.Hour < 0 || b.Hour > 23 || seen[k] || b.Days < 1 || b.Active < 0 || b.Active > b.Days || !finite(b.Median) || !finite(b.Scale) || b.Scale <= 0 {
				return f, fmt.Errorf("series %s: invalid bucket %d", s.Name, j+1)
			}
			seen[k] = true
			b.Routine = b.Days >= MinDays && float64(b.Active) >= MinShare*float64(b.Days)
		}
	}
	return f, nil
}

func finite(v float64) bool { return !math.IsNaN(v) && !math.IsInf(v, 0) }
