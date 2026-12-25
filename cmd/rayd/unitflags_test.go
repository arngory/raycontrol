package main

import (
	"go/ast"
	"go/parser"
	"go/token"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/arngory/raycontrol/internal/deploy"
)

// commandFlags are the flags cmdName defines in file.
func commandFlags(t *testing.T, file, cmdName string) []string {
	t.Helper()
	f, err := parser.ParseFile(token.NewFileSet(), file, nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, d := range f.Decls {
		fn, ok := d.(*ast.FuncDecl)
		if !ok || fn.Name.Name != cmdName {
			continue
		}
		ast.Inspect(fn, func(n ast.Node) bool {
			c, ok := n.(*ast.CallExpr)
			if !ok {
				return true
			}
			sel, ok := c.Fun.(*ast.SelectorExpr)
			if !ok {
				return true
			}
			if x, ok := sel.X.(*ast.Ident); !ok || x.Name != "fs" {
				return true
			}
			// fs.String("name", …), fs.StringVar(&v, "name", …), fs.Func("name", …)
			for _, a := range c.Args[:min(2, len(c.Args))] {
				if l, ok := a.(*ast.BasicLit); ok && l.Kind == token.STRING {
					s, _ := strconv.Unquote(l.Value)
					out = append(out, s)
					break
				}
			}
			return true
		})
	}
	if len(out) == 0 {
		t.Fatalf("no flags of %s in %s", cmdName, file)
	}
	return out
}

// Every flag a relay's units give rayd is one its subcommand knows: an
// unknown one ends the process at its start.
func TestRelayUnitFlags(t *testing.T) {
	known := map[string][]string{
		"relay":            commandFlags(t, "main.go", "cmdRelay"),
		"relay-entry":      commandFlags(t, "relayentry.go", "cmdRelayEntry"),
		"relay-entry-sock": commandFlags(t, "relayentrysock.go", "cmdRelayEntrySock"),
	}
	seen := map[string]bool{}
	resolvers := []netip.Addr{netip.MustParseAddr("192.0.2.53")}
	for _, f := range deploy.RelayEntryPlan(deploy.DefaultBinaries, 1<<30, deploy.EntryResolvers(resolvers)).Files {
		for l := range strings.Lines(string(f.Content)) {
			line, ok := strings.CutPrefix(strings.TrimSpace(l), "ExecStart="+deploy.DefaultBinaries.Rayd+" ")
			if !ok {
				continue
			}
			args := strings.Fields(line)
			flags, ok := known[args[0]]
			if !ok {
				continue
			}
			seen[args[0]] = true
			for _, a := range args[1:] {
				if name, ok := strings.CutPrefix(a, "-"); ok {
					name, _, _ = strings.Cut(name, "=")
					if !slices.Contains(flags, name) {
						t.Errorf("rayd %s does not know -%s, which its unit gives", args[0], name)
					}
				}
			}
		}
	}
	for name := range known {
		if !seen[name] {
			t.Errorf("no unit runs rayd %s", name)
		}
	}
}
