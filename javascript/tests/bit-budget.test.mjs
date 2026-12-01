// Intelligence Bound security v1, JS parity: S3-S7, header, context, middleware.
// License: Apache-2.0.

import assert from "node:assert/strict";
import {
    BitBudgetDifficultyOracle, BitLedger, ChargingNonceStore, ENERGY_LABEL,
    bitBudgetConfig, breakEven, difficultyFor, ledgerContextId,
} from "../src/bit-budget.mjs";
import { InMemoryNonceStore, NonceStoreUnavailable, maxwellsDefense } from "../src/maxwell-express.mjs";
import { solveChallenge } from "../src/maxwell.mjs";

const secret = Buffer.alloc(32, "b");

// S3: monotone, d_base inside the free budget, bounded, integer.
{
    const c = bitBudgetConfig({ bitsPerCall: 8 });
    assert.deepEqual([c.dBase, c.dMax, c.freeBits, c.windowSeconds, c.joulesPerHash], [12, 24, 65536, 86400, null]);
    assert.equal(difficultyFor(65536, c), 12);
    assert.equal(difficultyFor(65537, c), 13);
    assert.equal(difficultyFor(2 * 65536, c), 13);
    assert.equal(difficultyFor(2 * 65536 + 1, c), 14);
    assert.equal(difficultyFor(65536 * 2 ** 40, c), 24);
    let seed = 7;
    const rnd = () => ((seed = (seed * 1103515245 + 12345) % 2 ** 31) / 2 ** 31);
    for (let t = 0; t < 50; t++) {
        const dBase = Math.floor(rnd() * 33);
        const cfg = bitBudgetConfig({ bitsPerCall: 1 + rnd() * 1000, dBase,
            dMax: dBase + Math.floor(rnd() * (33 - dBase)), freeBits: [1, 7.5, 65536][t % 3] });
        const xs = Array.from({ length: 200 }, () => rnd() * cfg.freeBits * 2 ** Math.floor(rnd() * 60));
        xs.push(0, cfg.freeBits, cfg.freeBits * (1 + Number.EPSILON), 1e300);
        xs.sort((a, b) => a - b);
        let prev = -1;
        for (const x of xs) {
            const d = difficultyFor(x, cfg);
            assert.ok(Number.isInteger(d) && d >= 0 && d <= 32 && d <= cfg.dMax && d >= prev);
            if (x <= cfg.freeBits) assert.equal(d, cfg.dBase);
            prev = d;
        }
    }
    for (const bad of [{ dMax: 33 }, { dBase: 25 }, { dBase: -1 }, { freeBits: 0 }, { bitsPerCall: 0 },
        { bitsPerCall: Infinity }, { bitsPerCall: NaN }, { windowSeconds: 0 }, { joulesPerHash: -1 }]) {
        assert.throws(() => bitBudgetConfig({ bitsPerCall: 8, ...bad }));
    }
    console.log("[ok] S3 monotone bounded integer difficulty");
}

// S4: hash-unit asymmetry over a run of accepted calls.
{
    const cfg = bitBudgetConfig({ bitsPerCall: 3.5, dBase: 4, dMax: 12, freeBits: 100 });
    const oracle = new BitBudgetDifficultyOracle(cfg);
    const store = new InMemoryNonceStore({ maxEntries: 1e6, maxTtlSeconds: 300 });
    const exp = Math.floor(Date.now() / 1000) + 200;
    let total = 0;
    const n = 300;
    for (let i = 0; i < n; i++) {
        const inside = oracle.ledger.bitsExtracted("c") <= cfg.freeBits;
        const d = oracle.difficulty(null, { ledger_context: "c" });
        const m = 2 ** (d - cfg.dBase);
        assert.ok(m >= 1);
        if (inside) assert.equal(2 ** d, 2 ** cfg.dBase);
        total += 2 ** d;
        assert.equal(new ChargingNonceStore(store, oracle.ledger, "c", cfg.bitsPerCall)
            .consume(Buffer.from(String(i).padStart(16, "0")), exp), true);
    }
    assert.ok(total >= n * 2 ** cfg.dBase);
    console.log("[ok] S4 hash-unit asymmetry");
}

// S5: break-even flag, boundary, conditional label.
{
    const p = { hashes_per_bit: 256 };
    assert.equal(breakEven(p, { valuePerBit: 0.25, usdPerHash: 2 ** -10 }).break_even_flag, false);
    assert.equal(breakEven(p, { valuePerBit: 0.25 - 2 ** -20, usdPerHash: 2 ** -10 }).break_even_flag, true);
    assert.equal(breakEven(p, { valuePerBit: 1, usdPerHash: 1 }).status, "conditional");
    console.log("[ok] S5 break-even");
}

// S6: no charge on refusal or failure, for sync and async stores.
{
    const ledger = new BitLedger();
    const refuse = { consume: () => false };
    const boom = { consume: () => { throw new NonceStoreUnavailable("down"); } };
    const asyncBoom = { consume: async () => { throw new NonceStoreUnavailable("down"); } };
    assert.equal(new ChargingNonceStore(refuse, ledger, "c", 8).consume(Buffer.alloc(16), 0), false);
    assert.throws(() => new ChargingNonceStore(boom, ledger, "c", 8).consume(Buffer.alloc(16), 0));
    await assert.rejects(new ChargingNonceStore(asyncBoom, ledger, "c", 8).consume(Buffer.alloc(16), 0));
    assert.equal(await new ChargingNonceStore({ consume: async () => true }, ledger, "c", 8)
        .consume(Buffer.alloc(16), 0), true);
    assert.deepEqual([ledger.chargeCount, ledger.totalCharged], [1, 8]);
    console.log("[ok] S6 charge only on successful consume (sync and async)");
}

// S7: conservation under interleaved async consumers, and window rollover.
{
    let now = 1000;
    const ledger = new BitLedger({ windowSeconds: 60, clock: () => now });
    const seen = new Set();
    const store = { consume: async (nonce) => {
        await new Promise((r) => setImmediate(r));
        const k = nonce.toString("hex");
        if (seen.has(k)) return false;
        seen.add(k);
        return true;
    } };
    const nonces = Array.from({ length: 300 }, (_, i) => Buffer.from(String(i % 200).padStart(16, "0")));
    const results = await Promise.all(nonces.map((n, i) =>
        new ChargingNonceStore(store, ledger, "abcde"[i % 5], [1, 2.5, 8][i % 3]).consume(n, 0)));
    const accepted = results.filter(Boolean).length;
    assert.equal(accepted, 200);
    assert.equal(ledger.chargeCount, accepted);
    assert.ok(Math.abs(ledger.windowTotal() - ledger.totalCharged) < 1e-9);
    now += 60;
    assert.equal(ledger.bitsExtracted("a"), 0);
    ledger.gc();
    assert.equal(ledger.windows.size, 0);
    console.log("[ok] S7 conservation and window rollover");
}

// Price, header, energy label, context ids.
{
    const o = new BitBudgetDifficultyOracle(bitBudgetConfig({ bitsPerCall: 16 }));
    assert.equal(o.priceHeader("x"), "d=12; hashes-per-bit=256; free-bits-left=65536");
    assert.equal(o.price("x").units, "hashes/bit");
    assert.equal("energy_estimate" in o.price("x"), false);
    const e = new BitBudgetDifficultyOracle(bitBudgetConfig({ bitsPerCall: 16, joulesPerHash: 1e-9 }));
    assert.equal(e.price("x").energy_estimate.label, ENERGY_LABEL);
    assert.equal(e.price("x").energy_estimate.used_for_gating, false);
    assert.equal(ledgerContextId({ payerAddress: "0xABC", apiKey: "k", clientIp: "1.2.3.4" }), "x402:0xabc");
    const key = ledgerContextId({ apiKey: "secret-key" });
    assert.ok(key.startsWith("key:") && !key.includes("secret-key"));
    assert.equal(ledgerContextId({ clientIp: "203.0.113.77" }), "ip:203.0.113.0/24");
    assert.equal(ledgerContextId({ clientIp: "::ffff:203.0.113.77" }), "ip:203.0.113.0/24");
    assert.equal(ledgerContextId({ clientIp: "2001:db8:1:2::5" }), "ip:2001:db8:1::/48");
    assert.equal(ledgerContextId({}), "ip:unknown");
    console.log("[ok] price, header, energy label, context precedence");
}

// Middleware: header on challenge, one charge per accepted call, replay not charged.
{
    const oracle = new BitBudgetDifficultyOracle(bitBudgetConfig({ bitsPerCall: 8, dBase: 2, dMax: 6 }));
    const mw = maxwellsDefense({ serverSecret: secret, bitBudget: oracle });
    const call = async (headers = {}) => {
        const res = {
            code: null, body: null, headers: new Map(), forwarded: false,
            set(k, v) { this.headers.set(k.toLowerCase(), v); return this; },
            status(c) { this.code = c; return this; },
            json(b) { this.body = b; return this; },
        };
        await mw({ originalUrl: "/api", method: "GET", headers: { host: "h", ...headers },
            socket: { remoteAddress: "198.51.100.7" } }, res, () => { res.forwarded = true; });
        return res;
    };
    const first = await call();
    assert.equal(first.code, 401);
    assert.equal(first.headers.get("x-viridis-price"), "d=2; hashes-per-bit=0.5; free-bits-left=65536");
    assert.equal(first.body.price.units, "hashes/bit");
    const solution = await solveChallenge(first.body.challenge);
    const proof = { "x-maxwell-challenge": JSON.stringify(first.body.challenge),
        "x-maxwell-solution": JSON.stringify(solution) };
    assert.equal((await call(proof)).forwarded, true);
    assert.deepEqual([oracle.ledger.chargeCount, oracle.ledger.bitsExtracted("ip:198.51.100.0/24")], [1, 8]);
    const replay = await call(proof);
    assert.equal(replay.forwarded, false);
    assert.equal(oracle.ledger.chargeCount, 1);
    assert.match(replay.headers.get("x-viridis-price"), /free-bits-left=65528$/);
    assert.throws(() => maxwellsDefense({ serverSecret: secret, bitBudget: oracle, difficultyOracle: () => 1 }));
    console.log("[ok] middleware header, single charge, replay not charged");
}
