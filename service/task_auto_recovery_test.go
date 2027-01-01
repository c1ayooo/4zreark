package service

import "testing"

func TestAutoRecoveryExhausted(t *testing.T) {
	if maxTaskAutoRecoveries != 2 {
		t.Fatalf("maxTaskAutoRecoveries = %d, want 2", maxTaskAutoRecoveries)
	}
	cases := []struct {
		recoveries int
		want       bool
	}{
		{0, false},
		{1, false},
		{2, true},
		{3, true},
	}
	for _, c := range cases {
		if got := autoRecoveryExhausted(c.recoveries); got != c.want {
			t.Errorf("autoRecoveryExhausted(%d)=%v want %v", c.recoveries, got, c.want)
		}
	}
}
