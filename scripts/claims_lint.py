"""Honest-claims lint (S8). Standalone: stdlib only, so other repos can vendor it.

Fails when public copy (README/docs, site copy, server.json/service.json,
package descriptions, tool descriptions, receipt templates, docstrings):

  1. puts a theorem id (T-IB-NN[a-d], IB-L1, IB-T1, ...) in the same sentence as
     verified / proven / proved / Aristotle-verified / formally verified, unless
     the registry status is ``derived``, or ``conditional`` with the word
     "conditional" in that sentence. Ids missing from the registry fail;
  2. uses a banned phrase anywhere: "thermodynamically irrational",
     "energetically irrational", "guaranteed", "Landauer-verified",
     "physical minimum", "dissipate(s) energy";
  3. mentions joules without the conjecture label in the same sentence.

Usage:  python -m viridis_mcp_client.claims_lint --registry ib_claims.json PATH...
Exit 1 with one line per violation; exit 0 when clean.
"""

from __future__ import annotations

import argparse
import fnmatch
import json
import os
import re
import sys
from pathlib import Path
from typing import Dict, Iterable, List, Optional, Sequence, Tuple

ID_RE = re.compile(r"\b(T-IB-\d{2}[a-d]?|IB-L\d+|IB-T\d+|IB Lemma \d+|IB Theorem \d+)\b")
VERIFY_RE = re.compile(
    r"aristotle[- ]verified|formally[- ]verified|\bverified\b|\bproven\b|\bproved\b|✅\s*proved",
    re.IGNORECASE,
)
BANNED = ("thermodynamically irrational", "energetically irrational", "guaranteed",
          "landauer-verified", "physical minimum", "dissipate energy", "dissipates energy")
BANNED_RE = re.compile("|".join(r"\b" + re.escape(b) + r"\b" for b in BANNED), re.IGNORECASE)
JOULE_RE = re.compile(r"\bjoules?\b", re.IGNORECASE)

SCAN_SUFFIXES = {".md", ".json", ".toml", ".py", ".ts", ".mjs", ".js", ".html", ".txt", ".svg",
                 ".yml", ".yaml"}
DEFAULT_EXCLUDES = (
    "*/.git/*", "*/node_modules/*", "*/dist/*", "*/build/*", "*/.venv/*",
    "*/docs/artifacts/*",           # byte-pinned historical evidence snapshots
    "*/tests/fixtures/claims_lint/*",  # seeded bad fixtures
    "*/package-lock.json", "*/ib_claims.json", "*claims_lint.py", "*test_claims_lint.py",
    "*/.github/*", "*CODEX_NOTES.md", "*/work-packages/*", "*CHANGELOG.md",  # dated work logs
)
ALIASES = {"IB Lemma 1": "IB-L1", "IB Theorem 1": "IB-T1"}
STRENGTH = {"stub": 0, "conjecture": 1, "conditional": 2, "classical-model": 3,
            "derived-negative": 4, "derived": 5}

Violation = Tuple[str, int, str, str]
REGISTRY_DEFAULT = Path(__file__).with_name("ib_claims.json")


def load_statuses(registry_path: os.PathLike) -> Dict[str, str]:
    doc = json.loads(Path(registry_path).read_text(encoding="utf-8"))
    return {c["id"]: c["status"] for c in doc["claims"]}


def status_of(cid: str, statuses: Dict[str, str]) -> Optional[str]:
    cid = ALIASES.get(cid, cid)
    if cid in statuses:
        return statuses[cid]
    family = [s for k, s in statuses.items()
              if k.startswith(cid) and len(k) == len(cid) + 1 and k[-1].isalpha()]
    return min(family, key=STRENGTH.__getitem__) if family else None


_UNIT_START = re.compile(r"^\s*(\||#|[-*+] |>|\d+[.)] |```)")


def units(text: str) -> Iterable[Tuple[int, str]]:
    """Paragraph-like units: wrapped lines join; blank lines and markdown markers split."""
    start, buf = 0, []
    for lineno, line in enumerate(text.splitlines(), 1):
        if not line.strip() or _UNIT_START.match(line):
            if buf:
                yield start, " ".join(buf)
            buf = []
            if line.strip():
                start, buf = lineno, [line.strip()]
            continue
        if not buf:
            start = lineno
        buf.append(line.strip())
    if buf:
        yield start, " ".join(buf)


def sentences(unit: str) -> List[str]:
    out: List[str] = []
    for cell in unit.split("|"):  # markdown table cells are separate statements
        out.extend(x for x in re.split(r"(?<=[.!?])\s+(?=[A-Z*`\[(])", cell) if x.strip())
    return out


def lint_text(text: str, path: str, statuses: Dict[str, str]) -> List[Violation]:
    out: List[Violation] = []
    for lineno, line in enumerate(text.splitlines(), 1):
        # A table row is one claim when the row (not a single cell) carries the verification word.
        if line.lstrip().startswith("|") and VERIFY_RE.search(line):
            for cid in ID_RE.findall(line):
                st = status_of(cid, statuses)
                if not _ok(st, line):
                    out.append((path, lineno, "unearned-verified",
                                f"{cid} (status {st or 'not in registry'}) in a row marked verified"))
    for lineno, unit in units(text):
        prev_ids: List[str] = []
        for s in sentences(unit):
            low = s.lower()
            ids = ID_RE.findall(s)
            if VERIFY_RE.search(s):
                # "Backed by T-IB-05. Verified by Aristotle." -> the id carries over.
                for cid in ids or prev_ids:
                    st = status_of(cid, statuses)
                    if not _ok(st, s):
                        out.append((path, lineno, "unearned-verified",
                                    f"{cid} (status {st or 'not in registry'}): {s.strip()[:120]}"))
            m = BANNED_RE.search(s)
            if m:
                out.append((path, lineno, "banned-phrase", m.group(0)))
            if JOULE_RE.search(s) and "conjecture" not in low:
                out.append((path, lineno, "joules-without-conjecture-label", s.strip()[:120]))
            prev_ids = ids
    return sorted(set(out))


def _ok(status: Optional[str], sentence: str) -> bool:
    if status == "derived":
        return True
    return status == "conditional" and "conditional" in sentence.lower()


def iter_files(paths: Sequence[str], excludes: Sequence[str]) -> Iterable[Path]:
    for p in paths:
        root = Path(p)
        files = [root] if root.is_file() else sorted(root.rglob("*"))
        for f in files:
            posix = "/" + f.as_posix()
            if not f.is_file() or f.suffix not in SCAN_SUFFIXES:
                continue
            if any(fnmatch.fnmatch(posix, pat) for pat in excludes) and not root.is_file():
                continue
            yield f


def lint_paths(paths: Sequence[str], registry: os.PathLike,
               excludes: Sequence[str] = DEFAULT_EXCLUDES) -> List[Violation]:
    statuses = load_statuses(registry)
    out: List[Violation] = []
    for f in iter_files(paths, excludes):
        try:
            text = f.read_text(encoding="utf-8")
        except UnicodeDecodeError:
            continue
        out.extend(lint_text(text, str(f), statuses))
    return out


def main(argv: Optional[Sequence[str]] = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--registry", default=str(REGISTRY_DEFAULT))
    ap.add_argument("paths", nargs="+")
    args = ap.parse_args(argv)
    violations = lint_paths(args.paths, args.registry)
    for path, line, kind, detail in violations:
        print(f"{path}:{line}: {kind}: {detail}")
    print(f"claims-lint: {len(violations)} violation(s)", file=sys.stderr)
    return 1 if violations else 0


if __name__ == "__main__":
    sys.exit(main())
