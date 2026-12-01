# SPDX-License-Identifier: Apache-2.0
"""S8 for this repository + the vendored claims registry contract."""

from __future__ import annotations

import hashlib
import importlib.util
import json
from pathlib import Path

from maxwells_defense import BitBudgetConfig, BitBudgetDifficultyOracle, break_even

ROOT = Path(__file__).resolve().parents[2]
REGISTRY = ROOT / "ib_claims.json"
LINT = ROOT / "scripts" / "claims_lint.py"

# Pinned to viridis-security/mcp-services-sdk registry v2 (fix/ib-lemma-1-canon). See scripts/VENDORED.md.
PINNED = {
    REGISTRY: "fddaddb39a80067776a3a2691da099f5d6c67259927e0dd200c8ebf1d54ec478",
    LINT: "016b52492161d535268605ddb2869e979cb2eecccbbc32e43d8ef0c2b3c5d332",
}


def _lint_module():
    spec = importlib.util.spec_from_file_location("claims_lint", LINT)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def test_vendored_copies_are_pinned():
    for path, digest in PINNED.items():
        assert hashlib.sha256(path.read_bytes()).hexdigest() == digest, path


def test_every_named_claim_id_is_registered():
    ids = {c["id"] for c in json.loads(REGISTRY.read_text())["claims"]}
    o = BitBudgetDifficultyOracle(BitBudgetConfig(bits_per_call=8, joules_per_hash=1e-9))
    named = set(o.price("x")["backed_by"]) | set(o.price("x")["energy_estimate"]["backed_by"])
    named |= set(o.schedule()["backed_by"])
    assert named <= ids, named - ids
    assert break_even(o.price("x"), value_per_bit=1, usd_per_hash=1)["status"] == "conditional"


def test_S8_repository_copy_is_clean():
    lint = _lint_module()
    v = lint.lint_paths([str(ROOT)], REGISTRY)
    assert v == [], "\n".join(f"{p}:{n}: {k}: {d}" for p, n, k, d in v)


def test_S8_lint_fails_on_seeded_bad_text():
    lint = _lint_module()
    statuses = lint.load_statuses(REGISTRY)
    bad = (Path(__file__).parent / "fixtures" / "claims_lint" / "bad_README.md").read_text()
    kinds = {k for _, _, k, _ in lint.lint_text(bad, "seed", statuses)}
    assert kinds == {"unearned-verified", "banned-phrase", "joules-without-conjecture-label"}
