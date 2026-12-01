// Bit-budget pricing for Maxwell's Defense (Node 18+). Mirrors the Python
// maxwells_defense.bit_budget module.
//
//   d = dBase                                            if bits <= freeBits
//   d = min(dMax, dBase + ceil(log2(bits / freeBits)))   otherwise
//
// Information is counted in bits (Shannon counting bound of the tool's
// output, IB Lemma 1, derived). Cost is expected SHA-256 hashes, 2^d, under a
// random-oracle model. Joules appear only as an optional estimate labelled
// with the Intelligence Bound conjecture and are never used for gating.
//
// Apache-2.0.

import { createHash } from "node:crypto";
import { isIP } from "node:net";

export const PRICE_HEADER = "X-Viridis-Price";
export const ENERGY_LABEL = "not a physical floor (Intelligence Bound conjecture)";

const finitePositive = (x) => typeof x === "number" && Number.isFinite(x) && x > 0;

export function bitBudgetConfig({
    bitsPerCall, dBase = 12, dMax = 24, freeBits = 65536, windowSeconds = 86400,
    joulesPerHash = null,
} = {}) {
    if (!Number.isInteger(dBase) || !Number.isInteger(dMax) || !(0 <= dBase && dBase <= dMax && dMax <= 32)) {
        throw new Error("require integers 0 <= dBase <= dMax <= 32");
    }
    if (!finitePositive(bitsPerCall)) {
        throw new Error("bitsPerCall must be positive and finite; cap an unbounded tool before pricing");
    }
    if (!finitePositive(freeBits)) throw new Error("freeBits must be positive and finite");
    if (!Number.isInteger(windowSeconds) || windowSeconds <= 0) {
        throw new Error("windowSeconds must be a positive integer");
    }
    if (joulesPerHash !== null && !(typeof joulesPerHash === "number" && Number.isFinite(joulesPerHash) && joulesPerHash >= 0)) {
        throw new Error("joulesPerHash must be a nonnegative finite number");
    }
    return Object.freeze({ bitsPerCall, dBase, dMax, freeBits, windowSeconds, joulesPerHash });
}

export function difficultyFor(bitsExtracted, config) {
    if (!(bitsExtracted >= 0)) throw new Error("bitsExtracted must be nonnegative");
    if (bitsExtracted <= config.freeBits) return config.dBase;
    const step = Math.ceil(Math.log2(bitsExtracted / config.freeBits));
    return Math.min(config.dMax, config.dBase + Math.max(1, step));
}

/** Per-context bits in the current window. In-process; JS runs one turn at a time. */
export class BitLedger {
    constructor({ windowSeconds = 86400, clock = () => Math.floor(Date.now() / 1000) } = {}) {
        if (!Number.isInteger(windowSeconds) || windowSeconds <= 0) {
            throw new Error("windowSeconds must be a positive integer");
        }
        this.windowSeconds = windowSeconds;
        this.clock = clock;
        this.windows = new Map(); // ctx -> [windowStart, bits]
        this.totalCharged = 0;
        this.chargeCount = 0;
    }

    bitsExtracted(ctx) {
        const w = this.windows.get(ctx);
        if (!w || this.clock() - w[0] >= this.windowSeconds) return 0;
        return w[1];
    }

    charge(ctx, bits) {
        if (!finitePositive(bits)) throw new Error("bits must be positive and finite");
        const now = this.clock();
        let w = this.windows.get(ctx);
        if (!w || now - w[0] >= this.windowSeconds) {
            w = [now, 0];
            this.windows.set(ctx, w);
        }
        w[1] += bits;
        this.totalCharged += bits;
        this.chargeCount += 1;
    }

    windowTotal() {
        const now = this.clock();
        let total = 0;
        for (const [start, bits] of this.windows.values()) {
            if (now - start < this.windowSeconds) total += bits;
        }
        return total;
    }

    gc() {
        const now = this.clock();
        for (const [ctx, [start]] of this.windows) {
            if (now - start >= this.windowSeconds) this.windows.delete(ctx);
        }
    }
}

/**
 * Wrap a nonce store so a successful consume charges the ledger, and a failed
 * or throwing consume charges nothing. Synchronous stores charge in the same
 * turn; asynchronous stores (Redis) charge in the continuation that observes
 * the successful consume.
 */
export class ChargingNonceStore {
    constructor(inner, ledger, ctx, bits) {
        this.inner = inner;
        this.ledger = ledger;
        this.ctx = ctx;
        this.bits = bits;
    }

    consume(nonce, expiresAt) {
        const result = this.inner.consume(nonce, expiresAt);
        const settle = (ok) => {
            if (ok === true) this.ledger.charge(this.ctx, this.bits);
            return ok;
        };
        return result && typeof result.then === "function" ? result.then(settle) : settle(result);
    }

    gc(now) {
        if (typeof this.inner.gc === "function") this.inner.gc(now);
    }
}

const num = (x) => (Number.isInteger(x) ? String(x) : Number(x.toPrecision(6)).toString());

export class BitBudgetDifficultyOracle {
    constructor(config, ledger = new BitLedger({ windowSeconds: config.windowSeconds })) {
        if (ledger.windowSeconds !== config.windowSeconds) {
            throw new Error("ledger window must match config.windowSeconds");
        }
        this.config = config;
        this.ledger = ledger;
    }

    /** DifficultyOracle signature: (req, signals) => integer difficulty. */
    difficulty(req, signals = {}) {
        const ctx = signals.ledger_context || "ip:unknown";
        return difficultyFor(this.ledger.bitsExtracted(ctx), this.config);
    }

    price(ctx) {
        const cfg = this.config;
        const extracted = this.ledger.bitsExtracted(ctx);
        const d = difficultyFor(extracted, cfg);
        const expected = 2 ** d;
        const out = {
            difficulty: d,
            expected_hashes: expected,
            bits_per_call: cfg.bitsPerCall,
            hashes_per_bit: expected / cfg.bitsPerCall,
            free_bits_left: Math.max(0, cfg.freeBits - extracted),
            units: "hashes/bit",
            bits_units: "bits",
            backed_by: ["RO-HASH", "IB-L1"],
        };
        if (cfg.joulesPerHash !== null) {
            out.energy_estimate = {
                joules: expected * cfg.joulesPerHash, label: ENERGY_LABEL,
                status: "conjecture", backed_by: ["IB-CONJ"], used_for_gating: false,
            };
        }
        return out;
    }

    priceHeader(ctx) {
        const p = this.price(ctx);
        return `d=${p.difficulty}; hashes-per-bit=${num(p.hashes_per_bit)}; free-bits-left=${num(p.free_bits_left)}`;
    }
}

/** Conditional: uneconomic iff hashes_per_bit * usdPerHash > valuePerBit. */
export function breakEven(price, { valuePerBit, usdPerHash }) {
    const cost = price.hashes_per_bit * usdPerHash;
    return {
        break_even_flag: cost > valuePerBit, usd_cost_per_bit: cost, value_per_bit: valuePerBit,
        hashes_per_bit: price.hashes_per_bit, units: "usd/bit", status: "conditional",
        premises: [
            "attacker pays usd_per_hash per SHA-256 evaluation",
            "SHA-256 search modelled as a random oracle (RO-HASH)",
            "value_per_bit is the attacker's own valuation",
        ],
    };
}

function ipPrefix(ip) {
    const v = isIP(ip);
    if (v === 4) return ip.split(".").slice(0, 3).join(".") + ".0/24";
    if (v === 6) {
        const [head, tail = ""] = ip.split("::");
        const left = head ? head.split(":") : [];
        const right = tail ? tail.split(":") : [];
        const groups = [...left, ...Array(8 - left.length - right.length).fill("0"), ...right];
        return groups.slice(0, 3).map((g) => (parseInt(g || "0", 16)).toString(16)).join(":") + "::/48";
    }
    return null;
}

/**
 * Context precedence: x402 payer, else API key (hashed), else client IP /24
 * (IPv6 /48). Pass only identities you have verified; raw headers can be
 * rotated to reset the free budget.
 */
export function ledgerContextId({ payerAddress = null, apiKey = null, clientIp = null } = {}) {
    if (payerAddress) return "x402:" + String(payerAddress).trim().toLowerCase();
    if (apiKey) return "key:" + createHash("sha256").update(String(apiKey)).digest("hex").slice(0, 32);
    if (clientIp) {
        const ip = String(clientIp).replace(/^::ffff:(?=\d+\.)/, "");
        const prefix = ipPrefix(ip);
        return prefix ? "ip:" + prefix : "ip:unknown";
    }
    return "ip:unknown";
}
