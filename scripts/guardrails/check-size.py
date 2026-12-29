#!/usr/bin/env python3
"""Size limits with a ratchet (docs/guardrails/gates.md).

Usage:  check-size.py            check every tracked file
        check-size.py --update   shrink or remove baseline entries (never adds one)

Rules:
  - code files (CODE_EXT) max CODE_LIMIT lines, except generated, vendored and fixture files;
  - AGENTS.md max 40 lines, docs/guardrails/*.md max 150, CLAUDE.md is exactly "@AGENTS.md";
  - docs/guardrails/size-baseline.json lists code files that were over the limit when the
    ratchet started. A listed file may not grow. A new or unlisted file must fit. A listed file
    that shrank, fell under the limit or was deleted fails until `--update` records that.
"""
import json
import subprocess
import sys
from pathlib import PurePosixPath

CODE_LIMIT = 400
CODE_EXT = {".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs", ".sh", ".py", ".tf", ".go", ".css"}
EXCLUDED_DIRS = {"node_modules", "vendor", "fixtures", "__snapshots__", ".terraform", "migrations"}
LOCKFILES = {"package-lock.json", "pnpm-lock.yaml", "yarn.lock", ".terraform.lock.hcl"}
BASELINE = "docs/guardrails/size-baseline.json"
DOC_LIMITS = [("AGENTS.md", 40), ("CLAUDE.md", 1)]
GUARDRAIL_DOC_LIMIT = 150


def tracked():
    out = subprocess.run(["git", "ls-files", "-z"], capture_output=True, check=True).stdout
    return [p for p in out.decode("utf-8").split("\0") if p]


def read(path):
    try:
        with open(path, encoding="utf-8", errors="replace") as fh:
            return fh.read()
    except FileNotFoundError:
        return None


def count_lines(text):
    return len(text.splitlines())


def is_generated(path, text):
    name = PurePosixPath(path).name
    if ".generated." in name or name.endswith(".min.js"):
        return True
    head = "\n".join(text.splitlines()[:5])
    # `GENERATED ... DO NOT EDIT`, or Go's standard `// Code generated ... DO NOT EDIT.` (sqlc)
    return "generated" in head.lower() and "DO NOT EDIT" in head


def is_code(path):
    p = PurePosixPath(path)
    if p.suffix not in CODE_EXT or p.name in LOCKFILES:
        return False
    return not (set(p.parts[:-1]) & EXCLUDED_DIRS)


def code_sizes(files):
    sizes = {}
    for path in files:
        if not is_code(path):
            continue
        text = read(path)
        if text is None or is_generated(path, text):
            continue
        sizes[path] = count_lines(text)
    return sizes


def load_baseline():
    text = read(BASELINE)
    if text is None:
        return {}
    return dict(json.loads(text).get("files", {}))


def save_baseline(entries):
    data = {
        "limit": CODE_LIMIT,
        "note": "Oversize code files when the ratchet started. Shrink only: check-size.py --update.",
        "files": dict(sorted(entries.items())),
    }
    with open(BASELINE, "w", encoding="utf-8", newline="\n") as fh:
        json.dump(data, fh, indent=2)
        fh.write("\n")


def doc_problems(files):
    problems = []
    for path, limit in DOC_LIMITS:
        text = read(path)
        if text is None:
            problems.append(f"{path}: missing")
        elif count_lines(text) > limit:
            problems.append(f"{path}: {count_lines(text)} lines, max {limit}")
    claude = read("CLAUDE.md")
    if claude is not None and claude.strip() != "@AGENTS.md":
        problems.append("CLAUDE.md: must be exactly one line: @AGENTS.md")
    for path in files:
        p = PurePosixPath(path)
        if p.parent.as_posix() == "docs/guardrails" and p.suffix == ".md":
            text = read(path)
            if text is not None and count_lines(text) > GUARDRAIL_DOC_LIMIT:
                problems.append(f"{path}: {count_lines(text)} lines, max {GUARDRAIL_DOC_LIMIT}")
    return problems


def update(sizes, baseline):
    kept = {}
    for path, old in baseline.items():
        now = sizes.get(path)
        if now is None or now <= CODE_LIMIT:
            print(f"  removed {path} (deleted or under the limit)")
        else:
            kept[path] = min(old, now)
            if now < old:
                print(f"  lowered {path}: {old} -> {now}")
    save_baseline(kept)
    print(f"size baseline: {len(kept)} entries")
    return 0


def check(sizes, baseline, files):
    problems = doc_problems(files)
    hint = False
    for path, now in sorted(sizes.items()):
        old = baseline.get(path)
        if old is None and now > CODE_LIMIT:
            problems.append(f"{path}: {now} lines, max {CODE_LIMIT} (split it; the baseline takes no new files)")
        elif old is not None and now > old:
            problems.append(f"{path}: grew to {now} lines, baseline {old} (a listed file may not grow)")
        elif old is not None and now <= CODE_LIMIT:
            problems.append(f"{path}: now {now} lines, under the limit; remove it from the baseline")
            hint = True
        elif old is not None and now < old:
            problems.append(f"{path}: shrank to {now} lines, baseline {old} (lock it in)")
            hint = True
    for path in sorted(baseline):
        if path not in sizes:
            problems.append(f"{path}: in the baseline but deleted or no longer checked")
            hint = True
    if problems:
        print("size: FAIL")
        for p in problems:
            print(f"  {p}")
        if hint:
            print("  hint: run `python3 scripts/guardrails/check-size.py --update` and commit the baseline")
        return 1
    print(f"size: PASS ({len(sizes)} code files, max {CODE_LIMIT} lines; {len(baseline)} baselined)")
    return 0


def main(argv):
    files = tracked()
    sizes = code_sizes(files)
    baseline = load_baseline()
    if argv[1:] == ["--update"]:
        return update(sizes, baseline)
    if argv[1:]:
        print(__doc__)
        return 2
    return check(sizes, baseline, files)


if __name__ == "__main__":
    sys.exit(main(sys.argv))
