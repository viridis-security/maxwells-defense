"""Bit-budget pricing: metered information egress for agent tools.

A context (payer, API key, or client /24) may extract ``free_bits`` per
``window_seconds`` at difficulty ``d_base``. Past that, difficulty rises by one
leading-zero bit for each doubling of bits extracted, capped at ``d_max``:

    d = d_base                                                  if bits <= free_bits
    d = min(d_max, d_base + ceil(log2(bits / free_bits)))       otherwise

Units (do not overclaim):
  * information is counted in bits with Shannon counting bounds (SHANNON-COUNT, derived);
  * cost is counted in expected SHA-256 hashes, 2^d, under a random-oracle
    model (RO-HASH, classical model, not Lean);
  * joules appear only as an optional estimate labelled with the Intelligence
    Bound conjecture (IB-CONJ). They are never used for gating.

Invariants (tests in tests/test_bit_budget.py):
  S3  d is non-decreasing in bits extracted, equals d_base inside the free
      budget, never exceeds d_max, and is an integer in [0, 32].
  S4  expected hashes for n accepted calls >= n * 2^d_base, with exactly
      2^d_base per call inside the free budget.
  S5  break-even flag is true iff hashes_per_bit * usd_per_hash > value_per_bit;
      the output is labelled conditional.
  S6  a charge happens only when the nonce is consumed; a replay or a failing
      nonce store leaves the ledger unchanged.
  S7  sum of charges == ledger total under concurrency; windows roll over.

License: Apache-2.0
"""

from __future__ import annotations

import dataclasses
import hashlib
import ipaddress
import math
import threading
import time
from collections.abc import Callable, Mapping
from typing import Any

from .core import NonceStore

PRICE_HEADER = "X-Viridis-Price"
ENERGY_LABEL = "not a physical floor (Intelligence Bound conjecture)"


@dataclasses.dataclass(frozen=True)
class BitBudgetConfig:
    """Pricing configuration. ``bits_per_call`` comes from the tool's capability budget."""

    bits_per_call: float
    d_base: int = 12
    d_max: int = 24
    free_bits: float = 65536
    window_seconds: int = 86400
    joules_per_hash: float | None = None

    def __post_init__(self) -> None:
        if type(self.d_base) is not int or type(self.d_max) is not int:
            raise ValueError("d_base and d_max must be integers")
        if not 0 <= self.d_base <= self.d_max <= 32:
            raise ValueError("require 0 <= d_base <= d_max <= 32")
        if not (isinstance(self.bits_per_call, (int, float))
                and math.isfinite(self.bits_per_call) and self.bits_per_call > 0):
            raise ValueError(
                "bits_per_call must be a positive finite number; an unbounded tool has "
                "no Shannon bound and must be capped by the operator before pricing"
            )
        if not (math.isfinite(self.free_bits) and self.free_bits > 0):
            raise ValueError("free_bits must be positive and finite")
        if type(self.window_seconds) is not int or self.window_seconds <= 0:
            raise ValueError("window_seconds must be a positive integer")
        if self.joules_per_hash is not None and not (
            math.isfinite(self.joules_per_hash) and self.joules_per_hash >= 0
        ):
            raise ValueError("joules_per_hash must be a nonnegative finite number")


def difficulty_for(bits_extracted: float, config: BitBudgetConfig) -> int:
    """Pure difficulty schedule (S3)."""
    if bits_extracted < 0:
        raise ValueError("bits_extracted must be nonnegative")
    if bits_extracted <= config.free_bits:
        return config.d_base
    step = math.ceil(math.log2(bits_extracted / config.free_bits))
    return min(config.d_max, config.d_base + max(1, step))


class BitLedger:
    """Per-context bits extracted in the current window. Thread-safe, in-process.

    ``charge_on_consume`` runs the nonce consumption and the charge under one
    lock, so an accepted call is always charged and a failed consume never is.
    """

    def __init__(self, *, window_seconds: int = 86400,
                 clock: Callable[[], float] = time.time) -> None:
        if type(window_seconds) is not int or window_seconds <= 0:
            raise ValueError("window_seconds must be a positive integer")
        self.window_seconds = window_seconds
        self._clock = clock
        self._lock = threading.Lock()
        self._windows: dict[str, list[float]] = {}  # ctx -> [window_start, bits]
        self.total_charged: float = 0.0
        self.charge_count: int = 0

    def _current(self, ctx: str, now: float) -> list[float]:
        w = self._windows.get(ctx)
        if w is None or now - w[0] >= self.window_seconds:
            w = [now, 0.0]
            self._windows[ctx] = w
        return w

    def bits_extracted(self, ctx: str) -> float:
        with self._lock:
            w = self._windows.get(ctx)
            if w is None or self._clock() - w[0] >= self.window_seconds:
                return 0.0
            return w[1]

    def charge_on_consume(self, ctx: str, bits: float,
                          consume: Callable[[], bool]) -> bool:
        if not (math.isfinite(bits) and bits > 0):
            raise ValueError("bits must be positive and finite")
        with self._lock:
            ok = consume()  # may raise: ledger untouched
            if not ok:
                return False
            w = self._current(ctx, self._clock())
            w[1] += bits
            self.total_charged += bits
            self.charge_count += 1
            return True

    def window_total(self) -> float:
        """Bits held in live windows (for audits)."""
        with self._lock:
            now = self._clock()
            return sum(b for s, b in self._windows.values() if now - s < self.window_seconds)

    def gc(self) -> None:
        with self._lock:
            now = self._clock()
            for ctx in [c for c, (s, _) in self._windows.items()
                        if now - s >= self.window_seconds]:
                del self._windows[ctx]


class ChargingNonceStore:
    """Wrap a NonceStore so that a successful consume charges the ledger atomically."""

    def __init__(self, inner: NonceStore, ledger: BitLedger, ctx: str, bits: float) -> None:
        self._inner = inner
        self._ledger = ledger
        self._ctx = ctx
        self._bits = bits

    def consume(self, nonce: bytes, expires_at: int) -> bool:
        return self._ledger.charge_on_consume(
            self._ctx, self._bits, lambda: self._inner.consume(nonce, expires_at)
        )

    def gc(self, now: int) -> None:
        self._inner.gc(now)


class BitBudgetDifficultyOracle:
    """DifficultyOracle that prices information egress per ledger context.

    The ledger context is ``signals["ledger_context"]`` when present (set by
    the middleware from :func:`ledger_context_id`), else the Maxwell context id.
    """

    def __init__(self, config: BitBudgetConfig, ledger: BitLedger | None = None) -> None:
        self.config = config
        self.ledger = ledger or BitLedger(window_seconds=config.window_seconds)
        if self.ledger.window_seconds != config.window_seconds:
            raise ValueError("ledger window must match config.window_seconds")

    def __call__(self, context_id: str, signals: Mapping[str, Any]) -> int:
        return difficulty_for(self.ledger.bits_extracted(_ctx(context_id, signals)), self.config)

    def price(self, ctx: str) -> dict[str, Any]:
        cfg = self.config
        extracted = self.ledger.bits_extracted(ctx)
        d = difficulty_for(extracted, cfg)
        expected = 2 ** d
        out: dict[str, Any] = {
            "difficulty": d,
            "expected_hashes": expected,
            "bits_per_call": cfg.bits_per_call,
            "hashes_per_bit": expected / cfg.bits_per_call,
            "free_bits_left": max(0.0, cfg.free_bits - extracted),
            "units": "hashes/bit",
            "bits_units": "bits",
            "backed_by": ["RO-HASH", "SHANNON-COUNT"],
        }
        if cfg.joules_per_hash is not None:
            out["energy_estimate"] = {
                "joules": expected * cfg.joules_per_hash,
                "label": ENERGY_LABEL,
                "status": "conjecture",
                "backed_by": ["IB-CONJ"],
                "used_for_gating": False,
            }
        return out

    def price_header(self, ctx: str) -> str:
        p = self.price(ctx)
        return (f"d={p['difficulty']}; hashes-per-bit={_num(p['hashes_per_bit'])}; "
                f"free-bits-left={_num(p['free_bits_left'])}")

    def schedule(self) -> dict[str, Any]:
        """Public price schedule (for receipts); contains no context data."""
        cfg = self.config
        out = {
            "d_base": cfg.d_base, "d_max": cfg.d_max, "free_bits": cfg.free_bits,
            "window_seconds": cfg.window_seconds, "bits_per_call": cfg.bits_per_call,
            "rule": "d = d_base if bits <= free_bits else "
                    "min(d_max, d_base + ceil(log2(bits / free_bits)))",
            "cost_units": "expected SHA-256 hashes (random-oracle model)",
            "units": "bits",
            "backed_by": ["RO-HASH", "SHANNON-COUNT"],
        }
        if cfg.joules_per_hash is not None:
            out["joules_per_hash"] = cfg.joules_per_hash
            out["energy_label"] = ENERGY_LABEL
        return out


def _ctx(context_id: str, signals: Mapping[str, Any]) -> str:
    lc = signals.get("ledger_context")
    return lc if isinstance(lc, str) and lc else context_id


def _num(x: float) -> str:
    return str(int(x)) if float(x).is_integer() else f"{x:.6g}"


def break_even(price: Mapping[str, Any], *, value_per_bit: float,
               usd_per_hash: float) -> dict[str, Any]:
    """S5: is extraction at this price uneconomic for an attacker valuing bits at V?

    Conditional on the attacker's hash cost ``usd_per_hash`` and the
    random-oracle search model; not a physical bound.
    """
    hpb = price["hashes_per_bit"]
    cost = hpb * usd_per_hash
    return {
        "break_even_flag": cost > value_per_bit,
        "usd_cost_per_bit": cost,
        "value_per_bit": value_per_bit,
        "hashes_per_bit": hpb,
        "units": "usd/bit",
        "status": "conditional",
        "premises": [
            "attacker pays usd_per_hash per SHA-256 evaluation",
            "SHA-256 search modelled as a random oracle (RO-HASH)",
            "value_per_bit is the attacker's own valuation",
        ],
    }


def ledger_context_id(*, payer_address: str | None = None, api_key: str | None = None,
                      client_ip: str | None = None) -> str:
    """Context precedence: x402 payer, else API key (hashed), else client IP /24.

    Pass only identities the integrator has *verified* (a settled x402 payment,
    an authenticated key). Raw, unverified headers can be rotated to reset the
    free budget. IPv6 addresses use a /48 prefix; a /24 is not meaningful there.
    """
    if payer_address:
        return "x402:" + payer_address.strip().lower()
    if api_key:
        return "key:" + hashlib.sha256(api_key.encode("utf-8")).hexdigest()[:32]
    if client_ip:
        try:
            ip = ipaddress.ip_address(client_ip)
        except ValueError:
            return "ip:unknown"
        prefix = 24 if ip.version == 4 else 48
        return "ip:" + str(ipaddress.ip_network(f"{ip}/{prefix}", strict=False))
    return "ip:unknown"


IdentityResolver = Callable[[Mapping[str, str], "str | None"], "tuple[str | None, str | None]"]
