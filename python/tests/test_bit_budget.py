# SPDX-License-Identifier: Apache-2.0
"""S3-S7: bit-budget difficulty, hash-unit asymmetry, break-even, single charge, ledger."""

from __future__ import annotations

import json
import math
import random
import threading
import time

import pytest

from maxwells_defense import (
    BitBudgetConfig,
    BitBudgetDifficultyOracle,
    BitLedger,
    ChargingNonceStore,
    InMemoryNonceStore,
    break_even,
    difficulty_for,
    ledger_context_id,
    solve_challenge,
)
from maxwells_defense.core import Challenge
from maxwells_defense.errors import NonceStoreUnavailable
from maxwells_defense.middleware import WSGIMaxwellMiddleware

SECRET = b"s" * 32


def _exp() -> int:
    return int(time.time()) + 200


class Clock:
    def __init__(self, t: float = 1_000_000.0) -> None:
        self.t = t

    def __call__(self) -> float:
        return self.t


# ------------------------------------------------------------------------ S3
def test_S3_defaults_match_spec():
    c = BitBudgetConfig(bits_per_call=8)
    assert (c.d_base, c.d_max, c.free_bits, c.window_seconds) == (12, 24, 65536, 86400)
    assert c.joules_per_hash is None


@pytest.mark.parametrize("seed", range(50))
def test_S3_monotone_bounded_integer(seed):
    rng = random.Random(seed)
    d_base = rng.randint(0, 32)
    d_max = rng.randint(d_base, 32)
    cfg = BitBudgetConfig(bits_per_call=rng.uniform(0.01, 1e6), d_base=d_base, d_max=d_max,
                          free_bits=rng.choice([1, 7.5, 65536, 1e9]))
    xs = sorted(rng.uniform(0, cfg.free_bits * 2 ** rng.randint(0, 60)) for _ in range(200))
    xs += [0.0, cfg.free_bits, math.nextafter(cfg.free_bits, math.inf), 1e300]
    xs.sort()
    prev = -1
    for x in xs:
        d = difficulty_for(x, cfg)
        assert type(d) is int and 0 <= d <= 32
        assert d <= cfg.d_max
        assert d >= prev
        if x <= cfg.free_bits:
            assert d == cfg.d_base
        prev = d


def test_S3_steps_by_doubling():
    cfg = BitBudgetConfig(bits_per_call=1)
    assert difficulty_for(65536, cfg) == 12
    assert difficulty_for(65537, cfg) == 13
    assert difficulty_for(2 * 65536, cfg) == 13
    assert difficulty_for(2 * 65536 + 1, cfg) == 14
    assert difficulty_for(65536 * 2 ** 40, cfg) == 24


@pytest.mark.parametrize(
    "kwargs",
    [{"d_max": 33}, {"d_base": 25}, {"d_base": -1}, {"free_bits": 0},
     {"bits_per_call": 0}, {"bits_per_call": float("inf")}, {"bits_per_call": float("nan")},
     {"window_seconds": 0}, {"joules_per_hash": -1.0}],
)
def test_S3_config_rejects_out_of_range(kwargs):
    base = {"bits_per_call": 8}
    base.update(kwargs)
    with pytest.raises(ValueError):
        BitBudgetConfig(**base)


# ------------------------------------------------------------------------ S4
@pytest.mark.parametrize("seed", range(30))
def test_S4_hash_unit_asymmetry(seed):
    rng = random.Random(seed)
    cfg = BitBudgetConfig(bits_per_call=rng.choice([1, 3.5, 64, 4096]), d_base=rng.randint(0, 12),
                          d_max=rng.randint(12, 24), free_bits=rng.choice([10, 100, 65536]))
    oracle = BitBudgetDifficultyOracle(cfg, BitLedger(window_seconds=cfg.window_seconds,
                                                     clock=Clock()))
    store = InMemoryNonceStore(max_entries=10**6)
    n = rng.randint(1, 400)
    total = 0
    for i in range(n):
        inside = oracle.ledger.bits_extracted("c") + 0 <= cfg.free_bits
        d = oracle("ignored", {"ledger_context": "c"})
        h = 2 ** d
        m = 2 ** (d - cfg.d_base)
        assert m >= 1 and h == m * 2 ** cfg.d_base
        if inside:
            assert h == 2 ** cfg.d_base  # exactly 2^d_base per call inside the free budget
        total += h
        assert ChargingNonceStore(store, oracle.ledger, "c", cfg.bits_per_call).consume(
            i.to_bytes(8, "big"), _exp())
    assert total >= n * 2 ** cfg.d_base


def test_price_fields_and_header():
    cfg = BitBudgetConfig(bits_per_call=16)
    o = BitBudgetDifficultyOracle(cfg)
    p = o.price("ctx")
    assert p == {
        "difficulty": 12, "expected_hashes": 4096, "bits_per_call": 16,
        "hashes_per_bit": 256.0, "free_bits_left": 65536, "units": "hashes/bit",
        "bits_units": "bits", "backed_by": ["RO-HASH", "SHANNON-COUNT"],
    }
    assert o.price_header("ctx") == "d=12; hashes-per-bit=256; free-bits-left=65536"


def test_joules_only_as_labelled_conjecture_and_never_gates():
    plain = BitBudgetDifficultyOracle(BitBudgetConfig(bits_per_call=8))
    energy = BitBudgetDifficultyOracle(BitBudgetConfig(bits_per_call=8, joules_per_hash=1e-9))
    assert "energy_estimate" not in plain.price("x")
    e = energy.price("x")["energy_estimate"]
    assert e["label"] == "not a physical floor (Intelligence Bound conjecture)"
    assert e["status"] == "conjecture" and e["used_for_gating"] is False
    for bits in (0, 1e5, 1e9):
        plain.ledger._windows["x"] = [plain.ledger._clock(), bits]
        energy.ledger._windows["x"] = [energy.ledger._clock(), bits]
        assert plain("x", {}) == energy("x", {})


# ------------------------------------------------------------------------ S5
def test_S5_break_even_flag():
    price = {"hashes_per_bit": 256.0}
    # 256 * 2^-10 == 0.25 exactly
    at = break_even(price, value_per_bit=0.25, usd_per_hash=2 ** -10)
    assert at["break_even_flag"] is False  # boundary: equal is not '>'
    assert break_even(price, value_per_bit=0.25 - 2 ** -20, usd_per_hash=2 ** -10)[
        "break_even_flag"] is True
    assert break_even(price, value_per_bit=0.5, usd_per_hash=2 ** -10)["break_even_flag"] is False
    assert at["status"] == "conditional" and at["premises"]
    assert at["units"] == "usd/bit"


@pytest.mark.parametrize("seed", range(100))
def test_S5_iff(seed):
    rng = random.Random(seed)
    hpb, h, v = rng.uniform(0, 1e6), rng.uniform(0, 1e-6), rng.uniform(0, 1)
    assert break_even({"hashes_per_bit": hpb}, value_per_bit=v, usd_per_hash=h)[
        "break_even_flag"] is (hpb * h > v)


# ------------------------------------------------------------------------ S6
class RaisingStore:
    def consume(self, nonce, expires_at):
        raise NonceStoreUnavailable("down")

    def gc(self, now):
        pass


class RefusingStore:
    def consume(self, nonce, expires_at):
        return False

    def gc(self, now):
        pass


def test_S6_ledger_unchanged_when_consume_fails():
    ledger = BitLedger()
    with pytest.raises(NonceStoreUnavailable):
        ChargingNonceStore(RaisingStore(), ledger, "c", 8).consume(b"n" * 16, 10**12)
    assert not ChargingNonceStore(RefusingStore(), ledger, "c", 8).consume(b"n" * 16, 10**12)
    assert (ledger.total_charged, ledger.charge_count, ledger.bits_extracted("c")) == (0, 0, 0)


def _wsgi(bb, store=None, **kw):
    def app(environ, start_response):
        start_response("200 OK", [("Content-Type", "text/plain")])
        return [b"ok"]

    return WSGIMaxwellMiddleware(app, server_secret=SECRET, bit_budget=bb,
                                 nonce_store=store, **kw)


def _call(mw, headers=None, ip="203.0.113.77"):
    env = {"PATH_INFO": "/api", "REQUEST_METHOD": "GET", "HTTP_HOST": "h", "REMOTE_ADDR": ip}
    for k, v in (headers or {}).items():
        env["HTTP_" + k.upper().replace("-", "_")] = v
    out = {}

    def start_response(status, hdrs):
        out["status"], out["headers"] = status, dict(hdrs)

    body = b"".join(mw(env, start_response))
    return out["status"], out["headers"], body


def _solve(headers):
    chal = Challenge.from_dict(json.loads(headers["X-Maxwell-Challenge"]))
    return {"X-Maxwell-Challenge": headers["X-Maxwell-Challenge"],
            "X-Maxwell-Solution": json.dumps(solve_challenge(chal).to_dict())}


def test_S6_one_solve_per_call_through_middleware():
    bb = BitBudgetDifficultyOracle(BitBudgetConfig(bits_per_call=8, d_base=4, d_max=8))
    mw = _wsgi(bb)
    status, headers, body = _call(mw)
    assert status.startswith("401")
    assert headers["X-Viridis-Price"] == "d=4; hashes-per-bit=2; free-bits-left=65536"
    assert json.loads(body)["price"]["units"] == "hashes/bit"
    sol = _solve(headers)
    assert _call(mw, sol)[0] == "200 OK"
    assert (bb.ledger.charge_count, bb.ledger.total_charged) == (1, 8)
    status, headers, body = _call(mw, sol)  # replay
    assert status.startswith("401")
    assert json.loads(body)["error"] == "maxwell_replayed_solution"
    assert (bb.ledger.charge_count, bb.ledger.total_charged) == (1, 8)
    assert headers["X-Viridis-Price"].endswith("free-bits-left=65528")


def test_S6_store_failure_through_middleware_does_not_charge():
    bb = BitBudgetDifficultyOracle(BitBudgetConfig(bits_per_call=8, d_base=2, d_max=4))
    mw = _wsgi(bb, store=RaisingStore())
    _, headers, _ = _call(mw)
    status, _, _ = _call(mw, _solve(headers))
    assert status.startswith("401")
    assert bb.ledger.charge_count == 0 and bb.ledger.total_charged == 0


def test_bit_budget_and_oracle_are_exclusive():
    bb = BitBudgetDifficultyOracle(BitBudgetConfig(bits_per_call=8))
    with pytest.raises(ValueError):
        WSGIMaxwellMiddleware(lambda e, s: [], server_secret=SECRET, bit_budget=bb,
                              difficulty_oracle=bb)


# ------------------------------------------------------------- context id
def test_context_precedence_and_privacy():
    assert ledger_context_id(payer_address="0xABC", api_key="k", client_ip="1.2.3.4") == "x402:0xabc"
    key_ctx = ledger_context_id(api_key="secret-key", client_ip="1.2.3.4")
    assert key_ctx.startswith("key:") and "secret-key" not in key_ctx
    assert ledger_context_id(client_ip="203.0.113.77") == "ip:203.0.113.0/24"
    assert ledger_context_id(client_ip="2001:db8:1:2::5") == "ip:2001:db8:1::/48"
    assert ledger_context_id() == "ip:unknown"


def test_same_slash24_shares_budget_and_resolver_overrides():
    bb = BitBudgetDifficultyOracle(BitBudgetConfig(bits_per_call=8, d_base=2, d_max=4))
    mw = _wsgi(bb)
    _, h, _ = _call(mw, ip="198.51.100.1")
    assert _call(mw, _solve(h), ip="198.51.100.1")[0] == "200 OK"
    assert bb.ledger.bits_extracted("ip:198.51.100.0/24") == 8

    seen = []
    mw2 = _wsgi(bb, identity_resolver=lambda hdrs, ip: (seen.append(ip) or ("0xFEED", None)))
    _, h, _ = _call(mw2, ip="198.51.100.9")
    assert _call(mw2, _solve(h), ip="198.51.100.9")[0] == "200 OK"
    assert bb.ledger.bits_extracted("x402:0xfeed") == 8 and seen


# ------------------------------------------------------------------------ S7
@pytest.mark.parametrize("seed", range(5))
def test_S7_concurrent_conservation(seed):
    rng = random.Random(seed)
    ledger = BitLedger()
    store = InMemoryNonceStore(max_entries=10**6)
    nonces = [rng.randbytes(16) for _ in range(300)]
    work = [(rng.choice("abcde"), rng.choice(nonces), rng.choice([1, 2.5, 8, 64]))
            for _ in range(2000)]
    accepted = []
    lock = threading.Lock()

    def worker(chunk):
        for ctx, nonce, bits in chunk:
            if ChargingNonceStore(store, ledger, ctx, bits).consume(nonce, _exp()):
                with lock:
                    accepted.append((ctx, nonce, bits))

    threads = [threading.Thread(target=worker, args=(work[i::16],)) for i in range(16)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()

    assert len({n for _, n, _ in accepted}) == len(accepted)  # each nonce once
    assert len(accepted) == len(set(nonces) & {n for _, n, _ in work})
    assert ledger.charge_count == len(accepted)  # no accepted call without a charge
    assert ledger.total_charged == pytest.approx(sum(b for *_, b in accepted))
    assert ledger.window_total() == pytest.approx(ledger.total_charged)
    for ctx in "abcde":
        assert ledger.bits_extracted(ctx) == pytest.approx(
            sum(b for c, _, b in accepted if c == ctx))


def test_S7_window_rollover_resets():
    clock = Clock()
    cfg = BitBudgetConfig(bits_per_call=1000, free_bits=1000, window_seconds=60)
    o = BitBudgetDifficultyOracle(cfg, BitLedger(window_seconds=60, clock=clock))
    store = InMemoryNonceStore(max_entries=10**6)
    for i in range(4):
        ChargingNonceStore(store, o.ledger, "c", 1000).consume(bytes([i]) * 8, _exp())
    assert o("x", {"ledger_context": "c"}) == 14
    clock.t += 59
    assert o.ledger.bits_extracted("c") == 4000
    clock.t += 1
    assert o.ledger.bits_extracted("c") == 0
    assert o("x", {"ledger_context": "c"}) == 12
    o.ledger.gc()
    assert o.ledger._windows == {}
    assert o.ledger.total_charged == 4000  # lifetime total is not reset
