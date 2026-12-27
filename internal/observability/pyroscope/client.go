// Package pyroscope is a read-only client for an operator-configured
// Grafana Pyroscope server. It asks for one profile over a time window and
// reduces it to the functions that hold the most self time, which is what
// a terminal can act on; it never renders or stores a flame graph image.
//
// Function names come from a remote profile and are untrusted text: they
// are escaped before they are returned, never interpreted, and never used
// to build a command.
package pyroscope

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/luiscorreiaOps/K8G/internal/evidence"
)

// maxResponseBytes caps a response body regardless of what the server
// claims. A flamebearer for a wide selector is large but bounded.
const maxResponseBytes = 32 << 20

// maxFunctionNameLen bounds one returned function name.
const maxFunctionNameLen = 512

// DefaultLimit is how many functions Top returns when limit is not set.
const DefaultLimit = 20

type Client struct {
	BaseURL    string
	HTTPClient *http.Client
	// Headers are sent on every request, e.g. "X-Scope-OrgID" for a
	// multi-tenant deployment. Values are never logged.
	Headers map[string]string
}

func New(baseURL string, timeout time.Duration) (*Client, error) {
	u, err := url.Parse(baseURL)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" || u.User != nil {
		return nil, errors.New("pyroscope base URL must be a plain http/https origin")
	}
	if timeout <= 0 || timeout > 60*time.Second {
		timeout = 15 * time.Second
	}
	return &Client{BaseURL: baseURL, HTTPClient: &http.Client{Timeout: timeout,
		CheckRedirect: func(*http.Request, []*http.Request) error { return errors.New("redirect denied") }}}, nil
}

// Function is one function's share of a profile.
type Function struct {
	Name string `json:"name"`
	// Self is the value attributed to this function's own frames, summed
	// over every node where the function appears. Total adds what those
	// frames called, the usual cumulative column; like every such column it
	// double counts a recursive function, which is why ranking and the
	// percentage use Self.
	Self        int64   `json:"self"`
	Total       int64   `json:"total"`
	SelfPercent float64 `json:"selfPercent"`
}

// Profile is one window of one profile type, reduced to its heaviest
// functions.
type Profile struct {
	Query      string     `json:"query"`
	From       time.Time  `json:"from"`
	Until      time.Time  `json:"until"`
	Units      string     `json:"units"`
	SampleRate int        `json:"sampleRate,omitempty"`
	TotalValue int64      `json:"totalValue"`
	Functions  []Function `json:"functions"`
	// Truncated is true when more functions were present than returned.
	Truncated bool `json:"truncated,omitempty"`
}

// flamebearer is the subset of Pyroscope's /pyroscope/render response this
// package reads. Levels hold flat quadruples per node:
// [offset, total, self, name index].
type flamebearer struct {
	Flamebearer struct {
		Names    []string  `json:"names"`
		Levels   [][]int64 `json:"levels"`
		NumTicks int64     `json:"numTicks"`
	} `json:"flamebearer"`
	Metadata struct {
		Units      string `json:"units"`
		SampleRate int    `json:"sampleRate"`
	} `json:"metadata"`
}

// Top asks for query over [from, until] and returns the limit functions
// with the most self value. query is a Pyroscope selector such as
// `process_cpu:cpu:nanoseconds:cpu:nanoseconds{namespace="shop"}`.
func (c *Client) Top(ctx context.Context, query string, from, until time.Time, limit int) (Profile, error) {
	if strings.TrimSpace(query) == "" {
		return Profile{}, errors.New("pyroscope query is required")
	}
	if !until.After(from) {
		return Profile{}, errors.New("pyroscope window must end after it starts")
	}
	if limit <= 0 || limit > 200 {
		limit = DefaultLimit
	}
	endpoint, err := url.Parse(strings.TrimSuffix(c.BaseURL, "/") + "/pyroscope/render")
	if err != nil {
		return Profile{}, err
	}
	q := url.Values{}
	q.Set("query", query)
	q.Set("from", strconv.FormatInt(from.Unix(), 10))
	q.Set("until", strconv.FormatInt(until.Unix(), 10))
	q.Set("format", "json")
	endpoint.RawQuery = q.Encode()

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint.String(), nil)
	if err != nil {
		return Profile{}, err
	}
	req.Header.Set("Accept", "application/json")
	for k, v := range c.Headers {
		req.Header.Set(k, v)
	}
	resp, err := c.HTTPClient.Do(req)
	if err != nil {
		return Profile{}, err
	}
	defer func() { _ = resp.Body.Close() }()
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxResponseBytes+1))
	if err != nil {
		return Profile{}, err
	}
	if len(body) > maxResponseBytes {
		return Profile{}, errors.New("pyroscope response exceeded the size budget")
	}
	if resp.StatusCode != http.StatusOK {
		// The server's own message is remote text: report the status, not
		// the body.
		return Profile{}, fmt.Errorf("pyroscope responded with HTTP %d", resp.StatusCode)
	}
	var decoded flamebearer
	if err := json.Unmarshal(body, &decoded); err != nil {
		return Profile{}, errors.New("pyroscope response is not a flamebearer profile")
	}
	return reduce(decoded, query, from, until, limit)
}

// reduce turns a flamebearer into the heaviest functions by self value.
func reduce(f flamebearer, query string, from, until time.Time, limit int) (Profile, error) {
	names := f.Flamebearer.Names
	if len(names) == 0 {
		return Profile{}, errors.New("pyroscope profile carries no function names")
	}
	self := map[int]int64{}
	total := map[int]int64{}
	for _, level := range f.Flamebearer.Levels {
		for i := 0; i+3 < len(level); i += 4 {
			index := int(level[i+3])
			if index < 0 || index >= len(names) {
				return Profile{}, errors.New("pyroscope profile references a function name that is not in the table")
			}
			// Values come from the remote profile: a negative one or a sum
			// that wraps would silently drop a function from the ranking.
			if level[i+1] < 0 || level[i+2] < 0 || total[index] > math.MaxInt64-level[i+1] || self[index] > math.MaxInt64-level[i+2] {
				return Profile{}, errors.New("pyroscope profile carries a negative or overflowing value")
			}
			total[index] += level[i+1]
			self[index] += level[i+2]
		}
	}
	out := Profile{Query: query, From: from, Until: until, Units: f.Metadata.Units,
		SampleRate: f.Metadata.SampleRate, TotalValue: f.Flamebearer.NumTicks}
	for index, value := range self {
		if value <= 0 {
			continue
		}
		name := names[index]
		if len(name) > maxFunctionNameLen {
			// Cut on a character boundary, so the cut itself never shows
			// as an invalid byte.
			cut := maxFunctionNameLen
			for cut > 0 && !utf8.RuneStart(name[cut]) {
				cut--
			}
			name = name[:cut] + "…"
		}
		percent := 0.0
		if out.TotalValue > 0 {
			percent = float64(value) * 100 / float64(out.TotalValue)
		}
		out.Functions = append(out.Functions, Function{
			Name: evidence.EscapeUnsafe(name), Self: value, Total: total[index], SelfPercent: percent,
		})
	}
	sort.Slice(out.Functions, func(i, j int) bool {
		if out.Functions[i].Self != out.Functions[j].Self {
			return out.Functions[i].Self > out.Functions[j].Self
		}
		return out.Functions[i].Name < out.Functions[j].Name
	})
	if len(out.Functions) > limit {
		out.Functions = out.Functions[:limit]
		out.Truncated = true
	}
	return out, nil
}
