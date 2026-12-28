// Copyright (C) 2026 Mikko Parkkola. All rights reserved.
// Licensed under AGPL-3.0. See LICENSE file.

package cli

import (
	"fmt"
	"sort"
	"strings"

	"github.com/MikkoParkkola/nowifi/internal/techniques"
	"github.com/spf13/cobra"
	"github.com/spf13/pflag"
)

// referenceDoc renders docs/REFERENCE.md from the command tree and the
// technique registry.
func referenceDoc() string {
	var b strings.Builder
	b.WriteString("# nowifi reference\n\n")
	b.WriteString("Generated from the command tree and the technique registry. Run `make docs` after changing either.\n\n")
	b.WriteString("## Commands\n\n")
	writeCommandDoc(&b, rootCmd)

	b.WriteString("## Server options\n\n| Flag | Config key | Purpose |\n|---|---|---|\n")
	for _, f := range serverFlags {
		fmt.Fprintf(&b, "| `--%s` | `%s` | %s |\n", f.name, f.key, f.usage)
	}

	fmt.Fprintf(&b, "\n## Portal techniques (%d)\n\n| # | Technique | Notes |\n|---|---|---|\n", techniques.BypassTechniqueCount())
	for _, info := range techniques.BypassTechniqueInfos() {
		fmt.Fprintf(&b, "| %d | %s | %s |\n", info.Number, info.Name, techniqueNotes(info))
	}
	return b.String()
}

func techniqueNotes(info techniques.BypassTechniqueInfo) string {
	if labels := techniques.Labels(info); len(labels) > 0 {
		return strings.Join(labels, ", ")
	}
	return "-"
}

func writeCommandDoc(b *strings.Builder, c *cobra.Command) {
	if c == menubarCmd {
		fmt.Fprintf(b, "### `nowifi menubar`\n\nLaunch the macOS menubar app with the web dashboard (native macOS source builds only).\n\n")
		fmt.Fprintf(b, "- `--port`: Dashboard listen port\n\n")
		return
	}
	if c.Hidden || c.Name() == "help" || c.Name() == "completion" {
		return
	}
	path := c.CommandPath()
	if args := strings.TrimSpace(strings.TrimPrefix(c.Use, c.Name())); args != "" {
		path += " " + args
	}
	fmt.Fprintf(b, "### `%s`\n\n%s\n\n", path, c.Short)

	var flags []string
	add := func(f *pflag.Flag) {
		if f.Hidden || f.Name == "help" || f.Name == "version" {
			return
		}
		name := "--" + f.Name
		if f.Shorthand != "" {
			name = "-" + f.Shorthand + ", " + name
		}
		flags = append(flags, fmt.Sprintf("- `%s`: %s", name, f.Usage))
	}
	c.LocalNonPersistentFlags().VisitAll(add)
	c.PersistentFlags().VisitAll(add)
	if len(flags) > 0 {
		sort.Strings(flags)
		b.WriteString(strings.Join(flags, "\n") + "\n\n")
	}
	for _, sub := range c.Commands() {
		writeCommandDoc(b, sub)
	}
}
