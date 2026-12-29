#!/usr/bin/env python3
"""The shared commit and PR-title convention, for this repo's hooks and CI.

The rules: docs/guardrails/workflow.md (a summary of the maintainers' shared convention). The shared
cases are vendored byte-identical at docs/guardrails/commit-vectors.json; the ADR suite
(tests/adr/0008-*_test.go) runs them all.

  commit_convention.py commit FILE|-      a commit message (the commit-msg hook passes the file)
  commit_convention.py pr-title TITLE     a PR title that must end with an issue key (the shared rule)
  commit_convention.py pr-title-public T  a PR title of this public repo: the key is optional, but a
                                          trailing key must be well formed; max 90, valid header
  commit_convention.py main HEADER        a header as it lands on main (squash ` (#n)` allowed)
  commit_convention.py vectors FILE       run every case of a vectors file

Exit 0 = valid, 1 = invalid (the reason is printed), 2 = usage.
"""
import json
import re
import sys

TYPES = ("feat fix perf refactor docs test build ci chore revert style deps release ops content ux seo").split()
HEADER_RE = re.compile(r"^([a-z]+)(\([a-z0-9._/,-]+\))?!?: (\S.*)$")
IGNORED_RE = re.compile(
    r"^(Merge (pull request|branch|remote-tracking branch) |Merge [0-9a-f]{7,} into "
    r'|Revert "|fixup! |squash! |amend! )'
)
KEY = r"[A-Z][A-Z0-9]{1,9}-[0-9]+"
TITLE_KEYS_RE = re.compile(rf" \({KEY}(, {KEY})*\)$")
AI_RE = re.compile(
    r"(?im)^(co-authored-by:.*\b(claude|anthropic|codex|openai|gpt|chatgpt|copilot|gemini|ai assistant|multica)\b"
    r"|.*generated (with|by) .*(claude|codex|chatgpt|gpt|copilot|ai\b))"
)
MAX_HEADER = 100
MAX_TITLE = 90


def header_problem(header):
    m = HEADER_RE.match(header)
    if not m:
        return "header must be '<type>(<scope>): <subject>' (scope lower case: a-z 0-9 . _ / , -)"
    if m.group(1) not in TYPES:
        return f"type '{m.group(1)}' is not one of: {' '.join(TYPES)}"
    subject = m.group(3)
    if subject.endswith("."):
        return "subject must not end with '.'"
    if subject == subject.upper() and re.search(r"[A-Z]", subject):
        return "subject must not be ALL CAPS"
    if len(header) > MAX_HEADER:
        return f"header is {len(header)} characters, max {MAX_HEADER}"
    return None


def commit_problem(message):
    lines = [ln for ln in message.replace("\r\n", "\n").split("\n") if not ln.startswith("#")]
    while lines and not lines[-1].strip():
        lines.pop()
    if not lines:
        return "empty message"
    if IGNORED_RE.match(lines[0]):
        return None
    problem = header_problem(lines[0])
    if problem:
        return problem
    if len(lines) > 1 and lines[1].strip():
        return "leave one blank line between the header and the body"
    if AI_RE.search("\n".join(lines[1:])):
        return "no AI attribution (Co-Authored-By an AI, 'Generated with ...')"
    return None


def pr_title_problem(title):
    if len(title) > MAX_TITLE:
        return f"PR title is {len(title)} characters, max {MAX_TITLE}"
    if not TITLE_KEYS_RE.search(title):
        return "PR title must end with the issue key in brackets, e.g. ' (ABC-12)'"
    return header_problem(title)


def pr_title_public_problem(title):
    """This repo is public: external contributors have no issue key, so the key is optional."""
    if TITLE_KEYS_RE.search(title):
        return pr_title_problem(title)
    if len(title) > MAX_TITLE:
        return f"PR title is {len(title)} characters, max {MAX_TITLE}"
    return header_problem(title)


def main_problem(header):
    if IGNORED_RE.match(header):
        return None
    return header_problem(re.sub(r" \(#[0-9]+\)$", "", header))


CHECKS = {
    "commit": commit_problem,
    "pr-title": pr_title_problem,
    "pr-title-public": pr_title_public_problem,
    "main": main_problem,
}
SECTIONS = (("commit", "commit"), ("pr_title", "pr-title"), ("main_commit", "main"))


def run_vectors(path):
    with open(path, encoding="utf-8") as fh:
        data = json.load(fh)
    total = bad = 0
    for section, kind in SECTIONS:
        for case in data[section]["valid"]:
            total += 1
            problem = CHECKS[kind](case)
            if problem is not None:
                bad += 1
                print(f"  FAIL {section}: valid case rejected: {case!r} ({problem})")
        for case, why in data[section]["invalid"]:
            total += 1
            if CHECKS[kind](case) is None:
                bad += 1
                print(f"  FAIL {section}: invalid case accepted: {case!r} (expected: {why})")
    print(f"vectors: {total - bad}/{total} ok")
    return 1 if bad or total == 0 else 0


def main(argv):
    if len(argv) != 3 or argv[1] not in (*CHECKS, "vectors"):
        print(__doc__)
        return 2
    sys.stdout.reconfigure(newline="\n")
    kind, value = argv[1], argv[2]
    if kind == "vectors":
        return run_vectors(value)
    if kind == "commit":
        value = sys.stdin.read() if value == "-" else open(value, encoding="utf-8").read()
    problem = CHECKS[kind](value)
    first = value.replace("\r\n", "\n").split("\n", 1)[0]
    if problem:
        print(f"{kind}: FAIL - {first}\n  {problem}\n  rules: docs/guardrails/workflow.md")
        return 1
    print(f"{kind}: PASS - {first}")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
