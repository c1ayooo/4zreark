package api

import (
	"reflect"
	"testing"
)

func TestRiverStatesForFilter(t *testing.T) {
	cases := []struct {
		state string
		want  []string
	}{
		{"processing", []string{"running"}},
		{"pending", []string{"available", "retryable", "pending"}},
		{"failed", []string{"discarded", "cancelled"}},
		{"deadletter", []string{"discarded"}},
		{"", []string{"running", "available"}},
		{"unknown", []string{"running", "available"}},
	}
	for _, tc := range cases {
		if got := riverStatesForFilter(tc.state); !reflect.DeepEqual(got, tc.want) {
			t.Errorf("riverStatesForFilter(%q) = %v, want %v", tc.state, got, tc.want)
		}
	}
}
