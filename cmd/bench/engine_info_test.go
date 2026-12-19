package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestEngineInspection(t *testing.T) {
	rev := strings.Repeat("a", 40)
	digest := strings.Repeat("b", 64)
	data := `{"path":"/private/engine","sha256":"` + digest + `","protocol":1,"version":"dev","extra":"secret","build":{"revision":"` + rev + `","dirty":false,"os":"linux","arch":"x86_64","profile":"release","research":false,"rulepack_tool":false,"release_rulepacks":true}}`
	for _, declared := range []string{"", rev} {
		info := toolInfo{EngineRevision: declared, EngineSHA256: digest}
		if err := info.acceptInfo(data, "/private/engine"); err != nil {
			t.Fatal(err)
		}
		b, _ := json.Marshal(info)
		if info.EngineRevision != rev || info.EngineRevisionSource != "self_reported" || info.DeclaredRevision != declared || strings.Contains(string(b), "private") || strings.Contains(string(b), "secret") || !strings.Contains(string(b), `"dirty":false`) {
			t.Fatal(string(b))
		}
	}
	for _, bad := range []string{
		"{", "{}",
		strings.Replace(data, digest, strings.Repeat("0", 64), 1),
		strings.Replace(data, "private", "other", 1),
		strings.Replace(data, "linux", "/private", 1),
		strings.Replace(data, rev, "bad", 1),
		strings.Replace(data, `"research":false,`, "", 1),
		strings.Replace(data, `"dirty":false,`, "", 1),
		strings.Replace(data, `"revision":"`+rev+`",`, "", 1),
		strings.Replace(data, "1,", "0,", 1),
		strings.Replace(data, rev, strings.Repeat("c", 40), 1),
	} {
		info := toolInfo{EngineRevision: rev, EngineSHA256: digest}
		if info.acceptInfo(bad, "/private/engine") == nil {
			t.Fatal(bad)
		}
	}
	nullable := strings.Replace(data, `"`+rev+`","dirty":false`, `null,"dirty":null`, 1)
	unknown := toolInfo{EngineSHA256: digest}
	if err := unknown.acceptInfo(nullable, "/private/engine"); err != nil || unknown.EngineRevision != "" || unknown.EngineBuild.Dirty != nil {
		t.Fatal(unknown, err)
	}
	info := toolInfo{EngineSHA256: digest, EngineRevision: rev, EngineRevisionSource: "declared"}
	if err := info.acceptInfo(strings.Split(data, `"build"`)[0]+`"build":null}`, "/private/engine"); err != nil || info.EngineRevisionSource != "declared" || info.EngineInfo != "legacy_engine" {
		t.Fatal(info, err)
	}
}

func TestReportedBuildComparedByValue(t *testing.T) {
	dir := t.TempDir()
	for _, name := range []string{"a", "b"} {
		data := `{"run":{"tool":{"name":"lafke","engine_build":{"dirty":false}}},"corpora":[{"name":"` + name + `"}]}`
		if err := os.WriteFile(filepath.Join(dir, name+".json"), []byte(data), 0600); err != nil {
			t.Fatal(err)
		}
	}
	s, err := loadRun(dir)
	if err != nil || len(s.Tools) != 1 {
		t.Fatal(s.Tools, err)
	}
}

func TestInspectionCapability(t *testing.T) {
	skipWithoutShell(t)
	for _, tc := range []struct {
		help   string
		legacy bool
	}{
		{"  status   Show engine", true},
		{"  status   Show engine\n  info   Inspect", false},
		{"unknown", false},
	} {
		exe := writeScript(t, t.TempDir(), "cli", `if [ "$2" = "--help" ]; then printf '%s\n' '`+tc.help+`'; exit 0; fi
exit 1`)
		var info toolInfo
		if err := info.inspectEngine(exe, "/private"); (err == nil) != tc.legacy || (info.EngineInfo == "legacy_cli") != tc.legacy {
			t.Fatal(tc, err)
		}
	}
}
