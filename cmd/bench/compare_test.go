package main

import "testing"

func TestTimeChange(t *testing.T) {
	for _, c := range []struct {
		a, b stats
		want string
	}{
		{stats{Median: 10}, stats{Median: 10.5}, "about the same (+5%)"},
		{stats{Median: 10}, stats{Median: 5}, "faster, ×2.0 (-50%)"},
		{stats{Median: 10}, stats{Median: 15}, "slower, ×1.5 (+50%)"},
		{stats{Median: 10, Stdev: 4}, stats{Median: 15, Stdev: 4}, "about the same (+50%)"},
		{stats{Median: 0}, stats{Median: 5}, "–"},
	} {
		if got := timeChange(c.a, c.b); got != c.want {
			t.Errorf("timeChange(%v, %v) = %q, want %q", c.a, c.b, got, c.want)
		}
	}
}
