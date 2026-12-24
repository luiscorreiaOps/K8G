package cli

import (
	"slices"
	"time"
)

// Text tables list rows in a deliberate order (worst first, most first,
// newest first or by name) with ties broken by a name or ID column, so the
// same input always prints the same rows in the same order. -o json and
// -o yaml keep the order the data came in.

// rankOf is the position of value in order, most important first; a value
// not listed sorts after every listed one.
func rankOf(value string, order ...string) int {
	if i := slices.Index(order, value); i >= 0 {
		return i
	}
	return len(order)
}

// sortedRows returns a sorted copy of rows, leaving rows itself, and any
// structured output built from it, in its original order.
func sortedRows[T any](rows []T, compare func(a, b T) int) []T {
	out := slices.Clone(rows)
	slices.SortStableFunc(out, compare)
	return out
}

// newestFirst compares two optional times, the later one first; a missing
// time sorts after every known one.
func newestFirst(a, b *time.Time) int {
	switch {
	case a == nil && b == nil:
		return 0
	case a == nil:
		return 1
	case b == nil:
		return -1
	}
	return b.Compare(*a)
}
