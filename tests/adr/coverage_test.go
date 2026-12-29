package adr

// The ADR coverage gate (docs/guardrails/adr.md). It fails when an ADR has no test, a test names
// no ADR, a subtest asserts nothing or skips, a Status line is malformed, numbering has a gap, or
// the README index misses an ADR or shows the wrong title or status. There is no exemption list.

import (
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"testing"
)

var (
	adrFileRE  = regexp.MustCompile(`^(\d{4})-([a-z0-9]+(?:-[a-z0-9]+)*)\.md$`)
	testFileRE = regexp.MustCompile(`^(\d{4})-([a-z0-9-]+)_test\.go$`)
	titleRE    = regexp.MustCompile(`^# (\d{4})\. (\S.*)$`)
	statusRE   = regexp.MustCompile(`^- \*\*Status:\*\* (Proposed|Accepted|Deprecated|Superseded by \d{4})$`)
	indexRowRE = regexp.MustCompile(`^\| \[(\d{4})\]\((\d{4}-[a-z0-9-]+\.md)\) \| (.+?) \| (.+?) \|$`)
	asserts    = map[string]bool{
		"assertFile": true, "assertContains": true, "assertMatch": true, "assertNoMatch": true,
		"assertEqual": true, "Errorf": true, "Error": true, "Fatalf": true, "Fatal": true,
	}
)

type record struct{ num, slug, title, status string }

func records(t *testing.T) []record {
	t.Helper()
	entries, err := os.ReadDir(filepath.Join(root(t), "docs", "adr"))
	if err != nil {
		t.Fatalf("read docs/adr: %v", err)
	}
	var out []record
	for _, e := range entries {
		m := adrFileRE.FindStringSubmatch(e.Name())
		if m == nil {
			if e.Name() != "README.md" {
				t.Errorf("docs/adr/%s: not NNNN-kebab-slug.md", e.Name())
			}
			continue
		}
		lines := strings.Split(read(t, "docs/adr/"+e.Name()), "\n")
		r := record{num: m[1], slug: m[2]}
		if tm := titleRE.FindStringSubmatch(lines[0]); tm == nil || tm[1] != r.num {
			t.Errorf("docs/adr/%s: line 1 must be '# %s. <Title>'", e.Name(), r.num)
		} else {
			r.title = tm[2]
		}
		if len(lines) < 3 || !statusRE.MatchString(lines[2]) {
			t.Errorf("docs/adr/%s: line 3 must be '- **Status:** <Proposed|Accepted|Deprecated|Superseded by NNNN>'", e.Name())
		} else {
			r.status = statusRE.FindStringSubmatch(lines[2])[1]
		}
		out = append(out, r)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].num < out[j].num })
	if len(out) == 0 {
		t.Fatal("docs/adr: no ADRs found")
	}
	return out
}

func TestADRCoverage(t *testing.T) {
	recs := records(t)

	t.Run("ADRs are numbered from 0001 with no gaps", func(t *testing.T) {
		for i, r := range recs {
			assertEqual(t, r.num, fmt.Sprintf("%04d", i+1), "ADR number "+r.slug)
		}
	})

	t.Run("every ADR has its test and every test has its ADR", func(t *testing.T) {
		want := map[string]record{}
		for _, r := range recs {
			want[r.num+"-"+r.slug+"_test.go"] = r
		}
		entries, err := os.ReadDir(filepath.Join(root(t), "tests", "adr"))
		if err != nil {
			t.Fatalf("read tests/adr: %v", err)
		}
		seen := map[string]bool{}
		for _, e := range entries {
			if !testFileRE.MatchString(e.Name()) {
				continue
			}
			r, ok := want[e.Name()]
			if !ok {
				t.Errorf("tests/adr/%s: names no ADR (docs/adr/<same NNNN-slug>.md)", e.Name())
				continue
			}
			seen[e.Name()] = true
			checkTestFile(t, "tests/adr/"+e.Name(), r)
		}
		for name := range want {
			if !seen[name] {
				t.Errorf("tests/adr/%s: missing (every ADR has a test)", name)
			}
		}
	})

	t.Run("the README index lists every ADR with its title and status", func(t *testing.T) {
		rows := map[string][]string{}
		for _, line := range strings.Split(read(t, "docs/adr/README.md"), "\n") {
			if m := indexRowRE.FindStringSubmatch(line); m != nil {
				rows[m[1]] = m[2:]
			}
		}
		for _, r := range recs {
			row, ok := rows[r.num]
			if !ok {
				t.Errorf("docs/adr/README.md: no index row for %s", r.num)
				continue
			}
			assertEqual(t, row[0], r.num+"-"+r.slug+".md", "index link "+r.num)
			assertEqual(t, row[1], r.title, "index title "+r.num)
			assertEqual(t, row[2], r.status, "index status "+r.num)
			delete(rows, r.num)
		}
		for num := range rows {
			t.Errorf("docs/adr/README.md: index row %s has no ADR", num)
		}
	})
}

// checkTestFile: the file names its ADR, defines TestADRNNNN, never skips, and each t.Run
// subtest calls at least one assert.
func checkTestFile(t *testing.T, rel string, r record) {
	t.Helper()
	src := read(t, rel)
	if want := "ADR " + r.num + " — " + r.title; !strings.Contains(src, want) {
		t.Errorf("%s: must contain %q", rel, want)
	}
	if !strings.Contains(src, "func TestADR"+r.num+"(t *testing.T)") {
		t.Errorf("%s: must define func TestADR%s(t *testing.T)", rel, r.num)
	}
	f, err := parser.ParseFile(token.NewFileSet(), rel, src, 0)
	if err != nil {
		t.Errorf("%s: %v", rel, err)
		return
	}
	subtests := 0
	ast.Inspect(f, func(n ast.Node) bool {
		call, ok := n.(*ast.CallExpr)
		if !ok {
			return true
		}
		switch name := calleeName(call); name {
		case "Skip", "Skipf", "SkipNow":
			t.Errorf("%s: t.%s is not allowed (no skipped tests)", rel, name)
		case "Run":
			if len(call.Args) == 2 {
				if lit, ok := call.Args[1].(*ast.FuncLit); ok {
					subtests++
					if !callsAssert(lit.Body) {
						t.Errorf("%s: subtest %s asserts nothing", rel, exprString(call.Args[0]))
					}
				}
			}
		}
		return true
	})
	if subtests == 0 {
		t.Errorf("%s: no t.Run subtests (one per enforceable decision)", rel)
	}
}

func calleeName(call *ast.CallExpr) string {
	switch fn := call.Fun.(type) {
	case *ast.Ident:
		return fn.Name
	case *ast.SelectorExpr:
		return fn.Sel.Name
	}
	return ""
}

func callsAssert(body *ast.BlockStmt) bool {
	found := false
	ast.Inspect(body, func(n ast.Node) bool {
		if call, ok := n.(*ast.CallExpr); ok && asserts[calleeName(call)] {
			found = true
		}
		return !found
	})
	return found
}

func exprString(e ast.Expr) string {
	if lit, ok := e.(*ast.BasicLit); ok {
		return lit.Value
	}
	return "(unnamed)"
}
