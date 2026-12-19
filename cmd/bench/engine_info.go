package main

import (
	"encoding/json"
	"errors"
	"regexp"
)

type engineBuild struct {
	Revision         *string `json:"revision"`
	Dirty            *bool   `json:"dirty"`
	OS               string  `json:"os"`
	Arch             string  `json:"arch"`
	Profile          string  `json:"profile"`
	Research         *bool   `json:"research"`
	RulepackTool     *bool   `json:"rulepack_tool"`
	ReleaseRulepacks *bool   `json:"release_rulepacks"`
}

var (
	engineCommit  = regexp.MustCompile(`^[0-9a-f]{40}([0-9a-f]{24})?$`)
	engineVersion = regexp.MustCompile(`^(dev|ci|v?[0-9][0-9A-Za-z._+-]{0,63})$`)
	engineOS      = regexp.MustCompile(`^(linux|macos|windows|freebsd|openbsd|netbsd|android|illumos|dragonfly|solaris)$`)
	engineArch    = regexp.MustCompile(`^(x86_64|x86|aarch64|arm|riscv64|powerpc64|s390x|loongarch64)$`)
	infoCommand   = regexp.MustCompile(`(?m)^ *info[ \t]+`)
	statusCommand = regexp.MustCompile(`(?m)^ *status[ \t]+`)
)

func (t *toolInfo) inspectEngine(cli, path string) error {
	help, err := output(cli, "engine", "--help")
	if err != nil || !statusCommand.MatchString(help) {
		return errors.New("cannot determine engine info support")
	}
	if !infoCommand.MatchString(help) {
		t.EngineInfo = "legacy_cli"
		logf("engine info unavailable on legacy CLI, using status and staged digest")
		return nil
	}
	data, err := output(cli, "engine", "info", "--format", "json")
	if err != nil {
		return errors.New("engine info command failed")
	}
	return t.acceptInfo(data, path)
}

func (t *toolInfo) acceptInfo(data, path string) error {
	var info struct {
		Path, SHA256, Version string
		Protocol              int
		Build                 json.RawMessage
	}
	if json.Unmarshal([]byte(data), &info) != nil || info.Protocol <= 0 || !engineVersion.MatchString(info.Version) || info.Build == nil {
		return errors.New("invalid engine info")
	}
	if info.Path != path || info.SHA256 != t.EngineSHA256 || len(info.SHA256) != 64 {
		return errors.New("engine info does not match staged binary")
	}
	if t.Protocol != 0 && t.Protocol != info.Protocol {
		return errors.New("engine protocol differs from CLI protocol")
	}
	t.EngineVersion, t.Protocol = info.Version, info.Protocol
	if string(info.Build) == "null" {
		t.EngineInfo = "legacy_engine"
		logf("engine supplied no build metadata, using version and staged digest")
		return nil
	}
	// The CLI emits explicit nulls when source identity is unknown.
	var fields map[string]json.RawMessage
	if json.Unmarshal(info.Build, &fields) != nil || fields["revision"] == nil || fields["dirty"] == nil {
		return errors.New("missing engine source metadata")
	}
	var b engineBuild
	if json.Unmarshal(info.Build, &b) != nil ||
		!engineOS.MatchString(b.OS) || !engineArch.MatchString(b.Arch) ||
		(b.Profile != "release" && b.Profile != "debug") ||
		b.Research == nil || b.RulepackTool == nil || b.ReleaseRulepacks == nil {
		return errors.New("invalid engine build metadata")
	}
	if b.Revision != nil {
		if !engineCommit.MatchString(*b.Revision) {
			return errors.New("invalid reported engine revision")
		}
		t.DeclaredRevision = t.EngineRevision
		if t.DeclaredRevision != "" && t.DeclaredRevision != *b.Revision {
			return errors.New("declared and reported engine revisions differ")
		}
		t.EngineRevision, t.EngineRevisionSource = *b.Revision, "self_reported"
	}
	t.EngineBuild, t.EngineInfo = &b, "reported"
	return nil
}
