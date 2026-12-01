// Turn-crossing behaviour of the KEM double-ratchet: replies that overtake a
// mid-turn re-offer, echoed offers arriving after they were answered, and any
// interleaving the transport can produce (each sender's messages in order,
// the two directions arbitrarily interleaved). Also the skip-cache lifetime and
// the refusal of malformed KEM keys.

import { describe, expect, it } from "vitest";
import { ml_kem768 } from "@noble/post-quantum/ml-kem.js";
import { ml_dsa65 } from "@noble/post-quantum/ml-dsa.js";

import {
  initRatchet,
  ratchetDecrypt,
  ratchetEncrypt,
  KEM_STEP_INTERVAL,
  MAX_SKIP,
} from "../src/crypto/ratchet";
import type { RatchetState } from "../src/crypto/ratchet";
import { isValidKemPublicKey, verifyOpkInBatch, verifySpk } from "../src/crypto/prekeys";

const enc = new TextEncoder();
const dec = new TextDecoder();

function pair(seed = 11): { a: RatchetState; b: RatchetState } {
  const rk = new Uint8Array(64).fill(seed);
  return { a: initRatchet(rk, "initiator"), b: initRatchet(rk, "responder") };
}

function send(from: RatchetState, text: string): Uint8Array {
  return ratchetEncrypt(from, enc.encode(text));
}

function recv(to: RatchetState, body: Uint8Array): string {
  const r = ratchetDecrypt(to, body);
  if (!r.ok) {
    throw new Error(`decrypt failed: ${r.reason}`);
  }
  return dec.decode(r.plaintext);
}

/** Small deterministic PRNG (mulberry32) so a failing interleaving reproduces. */
function prng(seed: number): () => number {
  let t = seed >>> 0;
  return () => {
    t = (t + 0x6d2b79f5) >>> 0;
    let r = Math.imul(t ^ (t >>> 15), 1 | t);
    r = (r + Math.imul(r ^ (r >>> 7), 61 | r)) ^ r;
    return ((r ^ (r >>> 14)) >>> 0) / 4294967296;
  };
}

describe("replies that cross a turn", () => {
  it("accepts a reply to an offer retired by a mid-turn re-offer", () => {
    const { a, b } = pair();
    const burst: Uint8Array[] = [];
    for (let i = 0; i < KEM_STEP_INTERVAL; i += 1) {
      burst.push(send(a, `a${i}`));
    }
    // Bob reads the start of the burst and answers its offer...
    expect(recv(b, burst[0] as Uint8Array)).toBe("a0");
    const reply = send(b, "reply");
    // ...while Alice keeps talking past the re-offer interval.
    const late = send(a, `a${KEM_STEP_INTERVAL}`);
    expect(recv(a, reply)).toBe("reply");
    // The rest of Alice's old turn still reaches Bob, and the session goes on.
    for (let i = 1; i < KEM_STEP_INTERVAL; i += 1) {
      expect(recv(b, burst[i] as Uint8Array)).toBe(`a${i}`);
    }
    expect(recv(b, late)).toBe(`a${KEM_STEP_INTERVAL}`);
    expect(recv(b, send(a, "after"))).toBe("after");
    expect(recv(a, send(b, "and back"))).toBe("and back");
    expect(recv(b, send(a, "and again"))).toBe("and again");
  });

  it("ignores an echoed offer that arrives after it was answered", () => {
    const { a, b } = pair();
    expect(recv(b, send(a, "hello"))).toBe("hello");
    const b0 = send(b, "b0");
    const b1 = send(b, "b1"); // same turn, echoes Bob's offer
    expect(recv(a, b0)).toBe("b0");
    const a1 = send(a, "a1"); // answers Bob's offer
    expect(recv(a, b1)).toBe("b1"); // the echo lands after the answer
    const a2 = send(a, "a2");
    expect(recv(b, a1)).toBe("a1");
    const b2 = send(b, "b2"); // Bob answers a1 before a2 arrives
    expect(recv(a, b2)).toBe("b2");
    expect(recv(b, a2)).toBe("a2");
    // Both directions are still alive.
    expect(recv(b, send(a, "a3"))).toBe("a3");
    expect(recv(a, send(b, "b3"))).toBe("b3");
  });

  it("survives every interleaving of two in-order directions", () => {
    for (const seed of [1, 2, 3, 4, 5]) {
      const rand = prng(seed);
      const { a, b } = pair(seed);
      const toB: { body: Uint8Array; text: string }[] = [];
      const toA: { body: Uint8Array; text: string }[] = [];
      let sent = 0;
      for (let step = 0; step < 160; step += 1) {
        const roll = rand();
        if (roll < 0.3) {
          const text = `a-${seed}-${(sent += 1)}`;
          toB.push({ body: send(a, text), text });
        } else if (roll < 0.6) {
          const text = `b-${seed}-${(sent += 1)}`;
          toA.push({ body: send(b, text), text });
        } else if (roll < 0.8) {
          const next = toB.shift();
          if (next !== undefined) {
            expect(recv(b, next.body)).toBe(next.text);
          }
        } else {
          const next = toA.shift();
          if (next !== undefined) {
            expect(recv(a, next.body)).toBe(next.text);
          }
        }
      }
      for (const next of toB) {
        expect(recv(b, next.body)).toBe(next.text);
      }
      for (const next of toA) {
        expect(recv(a, next.body)).toBe(next.text);
      }
      expect(recv(b, send(a, "final-a"))).toBe("final-a");
      expect(recv(a, send(b, "final-b"))).toBe("final-b");
    }
  });
});

describe("skip-cache lifetime", () => {
  it("drops keys of a chain the conversation has moved past", () => {
    const { a, b } = pair();
    send(a, "lost");
    expect(recv(b, send(a, "kept"))).toBe("kept"); // caches the key for "lost"
    expect(b.skipped.size).toBe(1);
    expect(recv(a, send(b, "turn"))).toBe("turn");
    expect(recv(b, send(a, "new turn"))).toBe("new turn"); // a KEM-accept: new chain
    expect(b.skipped.size).toBe(0);
  });

  it("evicts the oldest keys instead of refusing once the cache is full", () => {
    const { a, b } = pair();
    // Fill the cache with MAX_SKIP missing messages.
    for (let i = 0; i < MAX_SKIP; i += 1) {
      send(a, `gap-${i}`);
    }
    expect(recv(b, send(a, "first"))).toBe("first");
    expect(b.skipped.size).toBe(MAX_SKIP);
    // One more missing message must still let the next one through.
    send(a, "gap-extra");
    expect(recv(b, send(a, "second"))).toBe("second");
    expect(b.skipped.size).toBe(MAX_SKIP);
  });
});

describe("malformed KEM keys", () => {
  const bad = new Uint8Array(1184).fill(0xff);

  it("tells a reduced key from an unreduced one", () => {
    expect(isValidKemPublicKey(ml_kem768.keygen().publicKey)).toBe(true);
    expect(isValidKemPublicKey(bad)).toBe(false);
    expect(isValidKemPublicKey(new Uint8Array(100))).toBe(false);
  });

  it("does not adopt a malformed offer from the peer", () => {
    const { a, b } = pair();
    expect(recv(b, send(a, "real offer"))).toBe("real offer");
    a.sendKemPk = bad; // the next message echoes it
    expect(recv(b, send(a, "junk offer"))).toBe("junk offer");
    // Bob can still send, encapsulating to the earlier, valid offer.
    expect(recv(a, send(b, "still fine"))).toBe("still fine");
  });

  it("leaves state untouched when encapsulation throws", () => {
    const { a, b } = pair();
    expect(recv(b, send(a, "hi"))).toBe("hi");
    b.peerKemPk = bad.slice();
    const hks = b.hks.slice();
    expect(() => send(b, "boom")).toThrow();
    expect(b.hks).toEqual(hks);
    expect(b.lastAction).toBe("recv");
  });

  it("verifies a bundle with a malformed key to false instead of throwing", () => {
    const ik = ml_dsa65.keygen();
    const spk = ml_kem768.keygen().publicKey;
    const sig = ml_dsa65.sign(spk, ik.secretKey);
    expect(verifySpk(spk, sig, ik.publicKey)).toBe(true);
    expect(verifySpk(spk, sig, new Uint8Array(10))).toBe(false);
    expect(verifySpk(bad, sig, ik.publicKey)).toBe(false);
    expect(verifyOpkInBatch(bad, 0, [new Uint8Array(64)], sig, ik.publicKey)).toBe(false);
  });
});
