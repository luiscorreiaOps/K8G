package operator

import "testing"

func TestControllerOptionsDefaultsToOneWorker(t *testing.T) {
	cases := []struct {
		name string
		in   int
		want int
	}{
		{"zero defaults to one", 0, 1},
		{"negative defaults to one", -3, 1},
		{"positive passes through", 5, 5},
		{"one stays one", 1, 1},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := controllerOptions(tc.in).MaxConcurrentReconciles
			if got != tc.want {
				t.Fatalf("controllerOptions(%d).MaxConcurrentReconciles = %d, want %d", tc.in, got, tc.want)
			}
		})
	}
}
