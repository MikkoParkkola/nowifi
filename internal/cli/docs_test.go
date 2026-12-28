// Copyright (C) 2026 Mikko Parkkola. All rights reserved.
// Licensed under AGPL-3.0. See LICENSE file.

package cli

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"

	"github.com/MikkoParkkola/nowifi/internal/techniques"
	"github.com/spf13/cobra"
)

func readDoc(t *testing.T, name string) string {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("..", "..", name))
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

// syncDoc fails when a generated document is stale. `make docs` rewrites it.
func syncDoc(t *testing.T, name, want string) {
	t.Helper()
	path := filepath.Join("..", "..", name)
	if os.Getenv("UPDATE_DOCS") == "1" {
		if err := os.WriteFile(path, []byte(want), 0o644); err != nil {
			t.Fatal(err)
		}
		return
	}
	if got := readDoc(t, name); got != want {
		t.Errorf("%s is out of date; run `make docs`", name)
	}
}

func TestReferenceDocIsCurrent(t *testing.T) {
	syncDoc(t, "docs/REFERENCE.md", referenceDoc())
}

var techniqueRowRE = regexp.MustCompile(`^\| (\d+) \| (\*\*[^|]+\*\*) \| ([^|]+) \| ([^|]+?) \|`)

// TestReadmeTechniqueTable checks that the README table lists every
// registered technique with the registry's labels.
func TestReadmeTechniqueTable(t *testing.T) {
	readme := readDoc(t, "README.md")
	start := strings.Index(readme, "| # | Technique | How it works | Severity |")
	if start < 0 {
		t.Fatal("README technique table not found")
	}
	end := start + strings.Index(readme[start:], "\n\n")
	lines := strings.Split(readme[start:end], "\n")
	infos := techniques.BypassTechniqueInfos()
	if len(lines)-2 != len(infos) {
		t.Fatalf("README lists %d techniques, want %d", len(lines)-2, len(infos))
	}
	table := []string{"| # | Technique | How it works | Severity | Notes |", "|---|-----------|-------------|----------|-------|"}
	for i, info := range infos {
		m := techniqueRowRE.FindStringSubmatch(lines[i+2])
		if m == nil {
			t.Fatalf("unexpected README row %q", lines[i+2])
		}
		if n, _ := strconv.Atoi(m[1]); n != info.Number {
			t.Fatalf("README row %d is numbered %d", info.Number, n)
		}
		table = append(table, fmt.Sprintf("| %d | %s | %s | %s | %s |", info.Number, m[2], m[3], m[4], techniqueNotes(info)))
	}
	syncDoc(t, "README.md", readme[:start]+strings.Join(table, "\n")+readme[end:])

	count := func(pred func(techniques.BypassTechniqueInfo) bool) []string {
		var out []string
		for _, info := range infos {
			if pred(info) {
				out = append(out, fmt.Sprintf("#%d", info.Number))
			}
		}
		return out
	}
	servers := count(func(i techniques.BypassTechniqueInfo) bool { return i.RequiresServer })
	findings := count(func(i techniques.BypassTechniqueInfo) bool { return techniques.ObservationOnly(i.ID) })
	optIn := count(func(i techniques.BypassTechniqueInfo) bool { return techniques.AffectsOthers(i.ID) })
	for _, want := range []string{
		fmt.Sprintf("**Needs a server:** %d techniques", len(servers)),
		"**Finding only:** " + joinAnd(findings),
		"**Opt-in:** " + joinAnd(optIn),
	} {
		if !strings.Contains(readme, want) {
			t.Errorf("README.md should contain %q", want)
		}
	}
	agents := readDoc(t, "AGENTS.md")
	want := fmt.Sprintf("%d portal techniques need a server, %d only report findings, and %d that affect others are opt-in", len(servers), len(findings), len(optIn))
	if !strings.Contains(agents, want) {
		t.Errorf("AGENTS.md should contain %q", want)
	}
}

func joinAnd(items []string) string {
	return strings.Join(items[:len(items)-1], ", ") + ", and " + items[len(items)-1]
}

var (
	codeSpanRE   = regexp.MustCompile("`((?:sudo )?nowifi(?: [^`]*)?)`")
	codeBlockRE  = regexp.MustCompile("(?s)```.*?```")
	codeLineRE   = regexp.MustCompile(`(?m)^\s*(?:[A-Z_]+=\S+ )?(?:sudo )?(nowifi(?: .*)?)$`)
	bareFlagRE   = regexp.MustCompile("`(--[a-z0-9-]+)`")
	commandWordR = regexp.MustCompile(`^[a-z][a-z0-9-]*$`)
)

// TestDocumentedCommandsExist checks every documented nowifi invocation.
func TestDocumentedCommandsExist(t *testing.T) {
	rootCmd.InitDefaultHelpFlag()
	rootCmd.InitDefaultVersionFlag()
	for _, name := range []string{"README.md", "AGENTS.md", "llms.txt", "CONTRIBUTING.md", "docs/recipes/vpn-over-quick-tunnel.md"} {
		doc := readDoc(t, name)
		var invocations []string
		for _, m := range codeSpanRE.FindAllStringSubmatch(doc, -1) {
			invocations = append(invocations, strings.TrimPrefix(m[1], "sudo "))
		}
		code := doc
		if name != "llms.txt" {
			code = strings.Join(codeBlockRE.FindAllString(doc, -1), "\n")
		}
		for _, m := range codeLineRE.FindAllStringSubmatch(code, -1) {
			if name == "llms.txt" && !strings.Contains(m[1], "#") {
				continue
			}
			invocations = append(invocations, m[1])
		}
		for _, inv := range invocations {
			if err := checkInvocation(inv); err != nil {
				t.Errorf("%s: %q: %v", name, inv, err)
			}
		}
		if name != "README.md" && name != "AGENTS.md" {
			continue
		}
		for _, m := range bareFlagRE.FindAllStringSubmatch(doc, -1) {
			flag := strings.TrimPrefix(m[1], "--")
			if !anyCommandHasFlag(rootCmd, flag) {
				t.Errorf("%s: no command has --%s", name, flag)
			}
		}
	}
}

func checkInvocation(inv string) error {
	inv, _, _ = strings.Cut(inv, "#")
	fields := strings.Fields(inv)[1:]
	cmd := rootCmd
	cmd.InitDefaultHelpFlag()
	i := 0
	for ; i < len(fields); i++ {
		sub := findSub(cmd, fields[i])
		if sub == nil {
			break
		}
		cmd = sub
		cmd.InitDefaultHelpFlag()
	}
	if i < len(fields) && commandWordR.MatchString(fields[i]) && !strings.Contains(cmd.Use, "<") && !strings.Contains(cmd.Use, "[") {
		return fmt.Errorf("unknown command %q under %q", fields[i], cmd.CommandPath())
	}
	if cmd == menubarCmd {
		return nil
	}
	for _, f := range fields[i:] {
		if f == "|" || f == "&&" || f == ">" || f == ";" {
			break
		}
		if !strings.HasPrefix(f, "-") || f == "-" {
			continue
		}
		name, _, _ := strings.Cut(strings.TrimLeft(f, "-"), "=")
		if strings.HasPrefix(f, "--") {
			if cmd.Flags().Lookup(name) == nil && cmd.InheritedFlags().Lookup(name) == nil && cmd.PersistentFlags().Lookup(name) == nil {
				return fmt.Errorf("%s has no --%s", cmd.CommandPath(), name)
			}
		} else if cmd.Flags().ShorthandLookup(name) == nil && cmd.InheritedFlags().ShorthandLookup(name) == nil && cmd.PersistentFlags().ShorthandLookup(name) == nil {
			return fmt.Errorf("%s has no -%s", cmd.CommandPath(), name)
		}
	}
	return nil
}

func findSub(c *cobra.Command, name string) *cobra.Command {
	for _, sub := range c.Commands() {
		if sub.Name() == name {
			return sub
		}
	}
	return nil
}

func anyCommandHasFlag(c *cobra.Command, name string) bool {
	if c.Flags().Lookup(name) != nil || c.PersistentFlags().Lookup(name) != nil {
		return true
	}
	for _, sub := range c.Commands() {
		if anyCommandHasFlag(sub, name) {
			return true
		}
	}
	return false
}

// TestDocumentedVersionsAgree checks that version claims match the release.
func TestDocumentedVersionsAgree(t *testing.T) {
	find := func(name, pattern string) string {
		m := regexp.MustCompile(pattern).FindStringSubmatch(readDoc(t, name))
		if m == nil {
			t.Fatalf("%s: no match for %s", name, pattern)
		}
		return m[1]
	}
	release := find("CHANGELOG.md", `(?m)^## \[(\d+\.\d+\.\d+)\]`)
	goVersion := find("go.mod", `(?m)^go (\S+)`)
	minor := release[:strings.LastIndex(release, ".")]

	checks := map[string][]string{
		"CLAUDE.md":                     {"v" + release, "Go " + goVersion},
		"homebrew/nowifi.rb":            {`version "` + release + `"`},
		"SECURITY.md":                   {minor + ".x"},
		".github/workflows/ci.yml":      {"'" + goVersion + "'"},
		".github/workflows/release.yml": {"'" + goVersion + "'"},
	}
	for name, wants := range checks {
		doc := readDoc(t, name)
		for _, want := range wants {
			if !strings.Contains(doc, want) {
				t.Errorf("%s should mention %s", name, want)
			}
		}
	}
	for _, name := range []string{".github/workflows/ci.yml", ".github/workflows/release.yml"} {
		for _, m := range regexp.MustCompile(`go-version: '([^']+)'`).FindAllStringSubmatch(readDoc(t, name), -1) {
			if m[1] != goVersion {
				t.Errorf("%s uses Go %s, want %s", name, m[1], goVersion)
			}
		}
	}
	for _, name := range []string{"README.md", "AGENTS.md", "CLAUDE.md", "CONTRIBUTING.md", "llms.txt"} {
		doc := readDoc(t, name)
		for _, m := range regexp.MustCompile(`Go (1\.\d+\.\d+)`).FindAllStringSubmatch(doc, -1) {
			if m[1] != goVersion {
				t.Errorf("%s mentions Go %s, want %s", name, m[1], goVersion)
			}
		}
	}
}
