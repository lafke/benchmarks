package main

import (
	"encoding/json"
	"testing"
)

func TestRecallOnlyJSON(t *testing.T) {
	tally := newTally(false)
	tally.add("x", true, true)
	tally.add("x", true, false)
	b, err := json.Marshal(tally.result())
	if err != nil {
		t.Fatal(err)
	}
	var a map[string]any
	if err = json.Unmarshal(b, &a); err != nil {
		t.Fatal(err)
	}
	for _, m := range []map[string]any{a, a["categories"].(map[string]any)["x"].(map[string]any)} {
		for _, k := range []string{"fp", "tn", "precision", "fpr", "f1", "youden_j"} {
			if v, ok := m[k]; !ok || v != nil {
				t.Errorf("%s = %v", k, v)
			}
		}
		if m["recall"] != 0.5 {
			t.Fatal(m)
		}
	}
	var old accuracy
	if err = json.Unmarshal(b, &old); err != nil || old.TP != 1 || old.FN != 1 {
		t.Fatal(err)
	}
}
