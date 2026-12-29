package adr

// The ADR test kit (docs/guardrails/testing.md). Every assert reports with t.Errorf and goes
// on, so one run lists every offence. Paths are relative to the repository root.

import (
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"testing"
)

var (
	rootOnce sync.Once
	rootDir  string
)

// root returns the repository root: the first parent directory that holds go.mod.
func root(t *testing.T) string {
	t.Helper()
	rootOnce.Do(func() {
		dir, err := os.Getwd()
		if err != nil {
			return
		}
		for {
			if _, err := os.Stat(filepath.Join(dir, "go.mod")); err == nil {
				rootDir = dir
				return
			}
			parent := filepath.Dir(dir)
			if parent == dir {
				return
			}
			dir = parent
		}
	})
	if rootDir == "" {
		t.Fatal("repository root (go.mod) not found")
	}
	return rootDir
}

// read returns the file content with CRLF folded to LF; a missing file fails the test.
func read(t *testing.T, rel string) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(root(t), filepath.FromSlash(rel)))
	if err != nil {
		t.Fatalf("read %s: %v", rel, err)
	}
	return strings.ReplaceAll(string(b), "\r\n", "\n")
}

func exists(t *testing.T, rel string) bool {
	t.Helper()
	_, err := os.Stat(filepath.Join(root(t), filepath.FromSlash(rel)))
	return err == nil
}

func assertFile(t *testing.T, rel string) {
	t.Helper()
	if !exists(t, rel) {
		t.Errorf("%s: missing", rel)
	}
}

func assertContains(t *testing.T, rel, want string) {
	t.Helper()
	if !strings.Contains(read(t, rel), want) {
		t.Errorf("%s: does not contain %q", rel, want)
	}
}

func assertMatch(t *testing.T, rel, pattern string) {
	t.Helper()
	if !regexp.MustCompile(pattern).MatchString(read(t, rel)) {
		t.Errorf("%s: no match for /%s/", rel, pattern)
	}
}

func assertNoMatch(t *testing.T, rel, pattern string) {
	t.Helper()
	if m := regexp.MustCompile(pattern).FindString(read(t, rel)); m != "" {
		t.Errorf("%s: must not match /%s/, found %q", rel, pattern, m)
	}
}

func assertEqual(t *testing.T, got, want, what string) {
	t.Helper()
	if got != want {
		t.Errorf("%s: got %q, want %q", what, got, want)
	}
}

// tracked lists the tracked files that match the git pathspecs; a git error fails the test.
func tracked(t *testing.T, pathspecs ...string) []string {
	t.Helper()
	out := run(t, "git", append([]string{"ls-files", "--"}, pathspecs...)...)
	var files []string
	for _, line := range strings.Split(strings.TrimSpace(out), "\n") {
		if line != "" {
			files = append(files, line)
		}
	}
	return files
}

// run executes a command in the repository root and returns its combined output.
func run(t *testing.T, name string, args ...string) string {
	t.Helper()
	cmd := exec.Command(name, args...)
	cmd.Dir = root(t)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("%s %s: %v\n%s", name, strings.Join(args, " "), err, out)
	}
	return string(out)
}

// runAllowFail executes a command in the repository root and returns its combined output,
// whatever its exit code (for checks that must reject an input).
func runAllowFail(t *testing.T, name string, args ...string) string {
	t.Helper()
	cmd := exec.Command(name, args...)
	cmd.Dir = root(t)
	out, _ := cmd.CombinedOutput()
	return string(out)
}

// python returns a Python 3 interpreter on PATH. The guardrail checkers are Python, so a
// missing interpreter fails the test (it never skips).
func python(t *testing.T) string {
	t.Helper()
	for _, p := range []string{"python3", "python"} {
		if path, err := exec.LookPath(p); err == nil {
			if exec.Command(path, "-c", "import sys; sys.exit(sys.version_info < (3, 8))").Run() == nil {
				return path
			}
		}
	}
	t.Fatal("python3 (3.8+) is required on PATH")
	return ""
}
