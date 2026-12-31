package adr

import (
	"encoding/json"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// ADR 0008 — Commits and PR titles follow the shared convention

const (
	vectorsFile = "docs/guardrails/commit-vectors.json"
	checker     = "scripts/guardrails/commit_convention.py"
)

var vectorsOKRE = regexp.MustCompile(`vectors: (\d+)/(\d+) ok`)

func TestADR0008(t *testing.T) {
	t.Run("the shared vectors file is vendored, tracked, LF-only, with every section filled", func(t *testing.T) {
		if len(tracked(t, vectorsFile)) != 1 {
			t.Errorf("%s: not tracked", vectorsFile)
		}
		b, err := os.ReadFile(filepath.Join(root(t), filepath.FromSlash(vectorsFile)))
		if err != nil {
			t.Fatalf("%s: %v", vectorsFile, err)
		}
		if strings.Contains(string(b), "\r") {
			t.Errorf("%s: CRLF line endings (must be LF, byte-identical to the shared copy)", vectorsFile)
		}
		var v map[string]json.RawMessage
		if err := json.Unmarshal(b, &v); err != nil {
			t.Fatalf("%s: %v", vectorsFile, err)
		}
		for _, s := range []string{"commit", "pr_title", "main_commit"} {
			var sec struct {
				Valid   []string          `json:"valid"`
				Invalid []json.RawMessage `json:"invalid"`
			}
			if err := json.Unmarshal(v[s], &sec); err != nil || len(sec.Valid) == 0 || len(sec.Invalid) == 0 {
				t.Errorf("%s: section %s must have valid and invalid cases (%v)", vectorsFile, s, err)
			}
		}
	})
	t.Run("the checker accepts every valid and rejects every invalid vector", func(t *testing.T) {
		out := run(t, python(t), checker, "vectors", vectorsFile)
		m := vectorsOKRE.FindStringSubmatch(out)
		if m == nil || m[1] != m[2] {
			t.Errorf("checker: %s", out)
		}
	})
	t.Run("the public PR title mode makes the key optional but keeps every other rule", func(t *testing.T) {
		py := python(t)
		for _, ok := range []string{"feat(pow): add a ramp", "feat(pow): add a ramp (ABC-12)"} {
			run(t, py, checker, "pr-title-public", ok)
		}
		for _, bad := range []string{"Add a ramp", "feat: add a ramp.", "feat: " + strings.Repeat("a", 90)} {
			cmd := runAllowFail(t, py, checker, "pr-title-public", bad)
			if !strings.Contains(cmd, "FAIL") {
				t.Errorf("pr-title-public accepted %q: %s", bad, cmd)
			}
		}
	})
	t.Run("the commit-msg hook, the PR title check and the main check all use the one checker", func(t *testing.T) {
		assertContains(t, "scripts/guardrails/check-commit-msg.sh", "commit_convention.py commit ")
		assertContains(t, "scripts/guardrails/check-pr-title.sh", "commit_convention.py pr-title-public ")
		assertContains(t, "scripts/guardrails/check-main.sh", "commit_convention.py main ")
		assertContains(t, "scripts/guardrails/check-commits.sh", "bash scripts/guardrails/check-commit-msg.sh -")
		assertContains(t, "lefthook.yml", "run: bash scripts/guardrails/check-commit-msg.sh {1}")
	})
	t.Run("there is no second commit checker", func(t *testing.T) {
		if exists(t, ".conform.yaml") {
			t.Error(".conform.yaml: remove it (commit_convention.py is the one checker)")
		}
		assertNoMatch(t, "lefthook.yml", `conform`)
		assertNoMatch(t, ".github/workflows/ci.yml", `conform`)
	})
	t.Run("CI checks every PR commit on pull_request, and landed headers on push", func(t *testing.T) {
		ci := read(t, "scripts/guardrails/ci.sh")
		pr := strings.Index(ci, `if [ "${GUARDRAILS_EVENT:-}" = "pull_request" ]; then`)
		push := strings.Index(ci, `elif [ "${GUARDRAILS_EVENT:-}" = "push" ]; then`)
		if pr < 0 || push < pr {
			t.Fatalf("scripts/guardrails/ci.sh: no pull_request / push branches")
		}
		prPart, pushPart := ci[pr:push], ci[push:]
		if !strings.Contains(prPart, "check-commits.sh") {
			t.Errorf("ci.sh: check-commits.sh is not run on pull_request")
		}
		// The title is the pr-title job's (below): a retitle re-runs it, not ci.yml. ci.sh checks a
		// title only when a local run sets one.
		if !strings.Contains(prPart, `if [ -n "${GUARDRAILS_PR_TITLE:-}" ]; then`) {
			t.Errorf("ci.sh: check-pr-title.sh is not guarded by GUARDRAILS_PR_TITLE")
		}
		if !strings.Contains(pushPart[:strings.Index(pushPart, "\nfi\n")], "check-main.sh") {
			t.Errorf("ci.sh: check-main.sh is not run on push")
		}
		wf := ".github/workflows/ci.yml"
		assertContains(t, wf, "run: bash scripts/guardrails/ci.sh")
		assertContains(t, wf, "GUARDRAILS_EVENT: ${{ github.event_name }}")
		assertNoMatch(t, wf, `GUARDRAILS_PR_TITLE`)
		assertContains(t, wf, "GUARDRAILS_BASE_BRANCH: ${{ github.base_ref }}")
		assertContains(t, wf, "fetch-depth: 0")
	})
	t.Run("CI checks the PR title in the pr-title job, re-run on an edit, title passed through env", func(t *testing.T) {
		wf := ".github/workflows/pr-title.yml"
		assertMatch(t, wf, `(?m)^\s+types: \[opened, edited, synchronize, reopened\]$`)
		assertNoMatch(t, wf, `(?m)^\s*pull_request_target:`)
		assertContains(t, wf, "GUARDRAILS_PR_TITLE: ${{ github.event.pull_request.title }}")
		assertContains(t, wf, "run: bash scripts/guardrails/check-pr-title.sh\n")
		assertNoMatch(t, wf, `(?m)^\s+run:.*\$\{\{`)
		assertContains(t, wf, "persist-credentials: false")
	})
	t.Run("squash-only merging is documented", func(t *testing.T) {
		assertContains(t, "docs/guardrails/workflow.md", "**Squash merge only.**")
	})
}
