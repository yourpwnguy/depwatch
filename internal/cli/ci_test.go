package cli

import "testing"

// TestCIExitCode pins the CI gate policy. The interesting case is the partial
// scan: it must fail closed (3) instead of passing, because a failed lookup
// means the package was never verified, not that it is safe.
func TestCIExitCode(t *testing.T) {
	tests := []struct {
		name     string
		breached bool
		partial  bool
		want     int
	}{
		{"clean pass", false, false, 0},
		{"policy breach", true, false, 2},
		{"incomplete scan fails closed", false, true, 3},
		{"breach wins when both", true, true, 2},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := ciExitCode(tt.breached, tt.partial); got != tt.want {
				t.Fatalf("ciExitCode(%v, %v) = %d, want %d", tt.breached, tt.partial, got, tt.want)
			}
		})
	}
}
