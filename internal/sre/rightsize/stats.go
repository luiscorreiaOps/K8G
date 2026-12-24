package rightsize

import (
	"fmt"
	"math"
	"sort"
	"strconv"
	"time"

	"k8s.io/apimachinery/pkg/api/resource"
)

// Plausibility bounds: a sample above them is refused as invalid.
const (
	maxPlausibleCores = 4096
	maxPlausibleBytes = 64 << 40
)

// percentile is the q-quantile (0..1) of sorted values by linear
// interpolation between closest ranks (numpy's default): h = (n-1)q,
// x[floor h] + (h - floor h)(x[floor h + 1] - x[floor h]).
func percentile(sorted []float64, q float64) float64 {
	n := len(sorted)
	if n == 0 {
		return 0
	}
	if n == 1 {
		return sorted[0]
	}
	h := float64(n-1) * q
	lo := int(math.Floor(h))
	if lo >= n-1 {
		return sorted[n-1]
	}
	return sorted[lo] + (h-float64(lo))*(sorted[lo+1]-sorted[lo])
}

func sortedCopy(v []float64) []float64 {
	s := append([]float64(nil), v...)
	sort.Float64s(s)
	return s
}

// medianMAD returns the median of values and their median absolute
// deviation from it.
func medianMAD(values []float64) (median, mad float64) {
	s := sortedCopy(values)
	median = percentile(s, 0.5)
	dev := make([]float64, len(s))
	for i, v := range s {
		dev[i] = math.Abs(v - median)
	}
	sort.Float64s(dev)
	return median, percentile(dev, 0.5)
}

// increase is how much a cumulative counter grew over its points (in
// time order). A drop is a counter reset: the counter restarted from zero,
// so the value after the drop is all the growth since the reset.
func increase(points []Point) float64 {
	total := 0.0
	for i := 1; i < len(points); i++ {
		d := points[i].Value - points[i-1].Value
		if d < 0 {
			d = points[i].Value
		}
		total += d
	}
	return total
}

// fit is a least-squares line through (x, y) and its R².
func fit(x, y []float64) (slope, intercept, r2 float64) {
	n := float64(len(x))
	if len(x) < 3 {
		return 0, 0, 0
	}
	var sx, sy float64
	for i := range x {
		sx += x[i]
		sy += y[i]
	}
	mx, my := sx/n, sy/n
	var sxx, sxy, syy float64
	for i := range x {
		dx, dy := x[i]-mx, y[i]-my
		sxx += dx * dx
		sxy += dx * dy
		syy += dy * dy
	}
	if sxx == 0 {
		return 0, my, 0
	}
	slope = sxy / sxx
	intercept = my - slope*mx
	if syy == 0 {
		return slope, intercept, 0
	}
	r2 = sxy * sxy / (sxx * syy)
	return slope, intercept, r2
}

// correlation is Pearson's r of x and y, ok false when either is flat.
func correlation(x, y []float64) (float64, bool) {
	if len(x) < 3 || len(x) != len(y) {
		return 0, false
	}
	n := float64(len(x))
	var sx, sy float64
	for i := range x {
		sx += x[i]
		sy += y[i]
	}
	mx, my := sx/n, sy/n
	var sxx, syy, sxy float64
	for i := range x {
		dx, dy := x[i]-mx, y[i]-my
		sxx += dx * dx
		syy += dy * dy
		sxy += dx * dy
	}
	if sxx == 0 || syy == 0 {
		return 0, false
	}
	return sxy / math.Sqrt(sxx*syy), true
}

// roundCPU rounds cores up to a sensible millicore step: 5m below 100m,
// 10m below 1 core, 50m above; never below minCPU.
func roundCPU(cores float64) float64 {
	m := math.Max(cores*1000, minCPUMilli)
	step := 50.0
	switch {
	case m < 100:
		step = 5
	case m < 1000:
		step = 10
	}
	// A tiny epsilon keeps 250.0000001 (float noise) at 250.
	return math.Ceil(m/step-1e-9) * step / 1000
}

// roundMemory rounds bytes up to a sensible MiB step: 4Mi below 256Mi,
// 16Mi below 2Gi, 64Mi above; never below minMemory.
func roundMemory(bytes float64) float64 {
	mi := math.Max(bytes/mib, minMemoryMi)
	step := 64.0
	switch {
	case mi < 256:
		step = 4
	case mi < 2048:
		step = 16
	}
	return math.Ceil(mi/step-1e-9) * step * mib
}

const (
	mib         = 1 << 20
	gib         = 1 << 30
	minCPUMilli = 10
	minMemoryMi = 16
)

// cpuText is a CPU amount as a Kubernetes quantity: "250m", "2".
func cpuText(cores float64) string {
	m := math.Round(cores * 1000)
	if math.Mod(m, 1000) == 0 {
		return strconv.FormatFloat(m/1000, 'f', 0, 64)
	}
	return strconv.FormatFloat(m, 'f', 0, 64) + "m"
}

// memText is a memory amount as a Kubernetes quantity: "384Mi", "2Gi",
// or plain bytes when it is not a whole MiB.
func memText(bytes float64) string {
	b := math.Round(bytes)
	switch {
	case b >= gib && math.Mod(b, gib) == 0:
		return strconv.FormatFloat(b/gib, 'f', 0, 64) + "Gi"
	case math.Mod(b, mib) == 0:
		return strconv.FormatFloat(b/mib, 'f', 0, 64) + "Mi"
	}
	return strconv.FormatFloat(b, 'f', 0, 64)
}

func cpuAmount(cores float64) *Amount { return &Amount{Value: cores, Text: cpuText(cores)} }
func memAmount(bytes float64) *Amount { return &Amount{Value: bytes, Text: memText(bytes)} }
func optCPU(v *float64) *Amount       { return optAmount(v, cpuAmount) }
func optMem(v *float64) *Amount       { return optAmount(v, memAmount) }
func optAmount(v *float64, f func(float64) *Amount) *Amount {
	if v == nil {
		return nil
	}
	return f(*v)
}

// ParseCPU reads a Kubernetes CPU quantity ("250m", "1.5") as cores.
func ParseCPU(s string) (float64, error) { return parseQuantity(s, maxPlausibleCores) }

// ParseMemory reads a Kubernetes memory quantity ("512Mi", "1G") as
// bytes.
func ParseMemory(s string) (float64, error) { return parseQuantity(s, maxPlausibleBytes) }

func parseQuantity(s string, max float64) (float64, error) {
	if len(s) > 64 {
		return 0, fmt.Errorf("quantity too long")
	}
	q, err := resource.ParseQuantity(s)
	if err != nil {
		return 0, err
	}
	v := q.AsApproximateFloat64()
	if !valid(v, max) {
		return 0, fmt.Errorf("quantity %q is out of range", s)
	}
	return v, nil
}

// valid is a finite, non-negative value no larger than max.
func valid(v, max float64) bool {
	return !math.IsNaN(v) && !math.IsInf(v, 0) && v >= 0 && v <= max
}

// fmtCores is cores for people: "0.245 cores", "245m".
func fmtCores(c float64) string {
	if c < 1 {
		return strconv.FormatFloat(c*1000, 'f', 0, 64) + "m"
	}
	return strconv.FormatFloat(c, 'f', 2, 64) + " cores"
}

// fmtBytes is bytes for people: "312Mi", "1.5Gi".
func fmtBytes(b float64) string {
	if b >= gib {
		return strconv.FormatFloat(b/gib, 'f', 2, 64) + "Gi"
	}
	return strconv.FormatFloat(b/mib, 'f', 0, 64) + "Mi"
}

func pct(f float64) string {
	return strconv.FormatFloat(f*100, 'f', 1, 64) + "%"
}

// fmtDuration is a duration in days and hours ("13d 23h", "5h").
func fmtDuration(d time.Duration) string {
	if d <= 0 {
		return "0h"
	}
	h := int(d.Round(time.Hour) / time.Hour)
	if d < time.Hour {
		return d.Round(time.Minute).String()
	}
	if h < 24 {
		return strconv.Itoa(h) + "h"
	}
	if h%24 == 0 {
		return strconv.Itoa(h/24) + "d"
	}
	return strconv.Itoa(h/24) + "d " + strconv.Itoa(h%24) + "h"
}
