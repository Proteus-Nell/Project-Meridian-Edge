// Regression tests for the executor findings of the codebase audit, run on two
// real executors (helpers/two-executor.ts) so the receiving side is the real
// pipeline: concurrent send and receive on one session, what a lock leaves in
// memory, the duress oracle in /rotate passphrase, the group state machine,
// focus handling with a group open, /add alias clashes, stale redraws, and
// peer-supplied timer bounds.

import { beforeEach, describe, expect, it, vi } from "vitest";

import * as api from "../src/net/api";
import { loadGroups } from "../src/terminal/executor/groups";
import type { Group } from "../src/terminal/executor/groups";
import { decodeAppPayload } from "../src/terminal/executor/payload";
import { purgeExpired } from "../src/terminal/executor/lifecycle";
import { saveContacts } from "../src/terminal/executor/context";
import type { Contact } from "../src/terminal/executor/records";
import { addContact, createPeer, deliver, run, wireTwoPeerNetwork } from "./helpers/two-executor";
import type { OutboxEntry, Peer } from "./helpers/two-executor";

vi.mock("../src/net/api", async () => {
  const actual = await vi.importActual<typeof import("../src/net/api")>("../src/net/api");
  return {
    ApiError: actual.ApiError,
    register: vi.fn(),
    loginChallenge: vi.fn(),
    loginVerify: vi.fn(),
    logout: vi.fn(),
    sessions: vi.fn(),
    uploadSpk: vi.fn(),
    uploadOpks: vi.fn(),
    keysStatus: vi.fn(),
    fetchBundle: vi.fn(),
    sendMessage: vi.fn(),
    fetchMessages: vi.fn(),
    ackMessages: vi.fn(),
  };
});

function must<T>(value: T | undefined | null, label = "value"): T {
  if (value === undefined || value === null) {
    throw new Error(`expected ${label} to be defined`);
  }
  return value;
}

/** Alice and Bob, contacts both ways, with a live ratchet session (Alice's KX
 * first message delivered, Bob's reply delivered back). */
async function talkingPair(): Promise<{ alice: Peer; bob: Peer; outbox: OutboxEntry[] }> {
  const { outbox } = wireTwoPeerNetwork();
  const alice = await createPeer("alice");
  const bob = await createPeer("bob");
  await addContact(alice, bob, "bob");
  await addContact(bob, alice, "alice");
  await run(alice, "/chat bob hello");
  await deliver(bob, must(outbox.shift()).envelope);
  await run(bob, "/chat alice hi");
  await deliver(alice, must(outbox.shift()).envelope);
  return { alice, bob, outbox };
}

beforeEach(() => {
  for (const fn of Object.values(api)) {
    if (typeof fn === "function" && "mockReset" in fn) {
      (fn as { mockReset: () => void }).mockReset();
    }
  }
});

describe("one session, two lanes (H6)", () => {
  it("never loses a send or a receive that overlap on the same session", async () => {
    const { alice, bob, outbox } = await talkingPair();
    // Bob has a few messages in flight while Alice keeps typing: each receive
    // on her receive lane overlaps a send on her command lane.
    for (let round = 0; round < 4; round += 1) {
      await run(bob, `/chat alice from bob ${round}`);
      const inbound = must(outbox.shift()).envelope;
      const receiving = deliver(alice, inbound);
      alice.executor.handle({ kind: "message", text: `from alice ${round}` });
      await receiving;
      await alice.executor.idle();
      expect(await deliver(bob, must(outbox.shift()).envelope)).toBe("ack");
    }
    // Both directions still decrypt afterwards.
    await run(alice, "/chat bob still here");
    await deliver(bob, must(outbox.shift()).envelope);
    expect(bob.output.text()).toContain("still here");
    await run(bob, "/chat alice me too");
    await deliver(alice, must(outbox.shift()).envelope);
    expect(alice.output.text()).toContain("me too");
    for (let round = 0; round < 4; round += 1) {
      expect(bob.output.text()).toContain(`from alice ${round}`);
      expect(alice.output.text()).toContain(`from bob ${round}`);
    }
    expect(alice.chrome.discarded).toEqual([]);
    expect(bob.chrome.discarded).toEqual([]);
  });

  it("serializes session critical sections", async () => {
    const { alice } = await talkingPair();
    const order: string[] = [];
    let release: () => void = () => {};
    const first = alice.executor.withSessionLock(async () => {
      order.push("first:start");
      await new Promise<void>((resolve) => {
        release = resolve;
      });
      order.push("first:end");
    });
    const second = alice.executor.withSessionLock(() => {
      order.push("second");
      return Promise.resolve();
    });
    await Promise.resolve();
    expect(order).toEqual(["first:start"]);
    release();
    await Promise.all([first, second]);
    expect(order).toEqual(["first:start", "first:end", "second"]);
  });
});

describe("what a lock leaves behind (H8)", () => {
  it("drops the session token and the contact list", async () => {
    const { alice } = await talkingPair();
    await run(alice, "/lock");
    expect(alice.executor.token).toBeNull();
    expect(alice.executor.contacts.size).toBe(0);
    await run(alice, "/sessions");
    expect(alice.output.text()).toContain("[E201]");
    await run(alice, "/chat bob");
    expect(alice.output.text()).toContain("[E403]");
  });

  it("locks on /logout even when the server cannot be reached", async () => {
    const { alice } = await talkingPair();
    vi.mocked(api.logout).mockRejectedValueOnce(new TypeError("network down"));
    await run(alice, "/logout");
    expect(alice.store.isUnlocked()).toBe(false);
    expect(alice.executor.identity).toBeNull();
    expect(alice.executor.token).toBeNull();
  });
});

describe("/rotate passphrase is not a duress oracle (H7)", () => {
  it("checks the current passphrase before it looks at the new one", async () => {
    const { alice } = await talkingPair();
    const duress = "a different 12 chars!";
    alice.shell.lines.push("yes");
    alice.shell.secrets.push(duress, duress);
    await run(alice, "/duress set");
    await run(alice, "/lock");
    // Wrong current passphrase, duress passphrase as the candidate.
    alice.shell.secrets.push("not the passphrase 1!", duress, duress);
    await run(alice, "/rotate passphrase");
    expect(alice.output.text()).toContain("[E208]");
    expect(alice.output.text()).not.toContain("[E211]");
  });
});

describe("group state machine (H10)", () => {
  async function teamOf(): Promise<{ alice: Peer; bob: Peer; outbox: OutboxEntry[]; gid: string }> {
    const { alice, bob, outbox } = await talkingPair();
    await run(alice, "/group new team bob");
    await deliver(bob, must(outbox.shift()).envelope);
    const gid = must((await loadGroups(bob.executor))[0]).gid;
    return { alice, bob, outbox, gid };
  }

  it("keeps a group the last member left listed and purgeable", async () => {
    const { alice, bob, outbox } = await teamOf();
    await run(bob, "/group leave team");
    await deliver(alice, must(outbox.shift()).envelope);
    await run(alice, "/group leave team");
    const groups = await loadGroups(alice.executor);
    expect(groups).toHaveLength(1);
    expect(groups[0]?.members).toEqual([]);
    expect(groups[0]?.active).toBe(false);
    await run(alice, "/group purge team");
    expect(await loadGroups(alice.executor)).toEqual([]);
  });

  it("refuses removing yourself, which /group leave is for", async () => {
    const { alice } = await teamOf();
    await run(alice, `/group remove team ${alice.uid}`);
    expect(alice.output.text()).toContain("/group leave team");
    expect(must((await loadGroups(alice.executor))[0]).members).toContain(alice.uid);
  });

  it("ignores ordinary traffic for a group this device left, and rejoins on a new invite", async () => {
    const { alice, bob, outbox, gid } = await teamOf();
    await run(bob, "/group leave team");
    outbox.length = 0; // alice never hears of it, so her roster still lists bob
    await run(alice, "/group open team");
    await run(alice, "still talking?");
    await deliver(bob, must(outbox.shift()).envelope);
    expect(await bob.store.listKeys(`gmsg/${gid}/`)).toEqual([]);
    // Alice adds bob back: an invite to him, a notice to nobody else.
    await run(alice, `/group remove team ${bob.uid}`);
    outbox.length = 0;
    await run(alice, "/group add team bob");
    await deliver(bob, must(outbox.shift()).envelope);
    const group = must((await loadGroups(bob.executor))[0]);
    expect(group.active).toBe(true);
    expect(group.members).toContain(bob.uid);
  });

  it("does not store a blank message for an invite carried on the handshake", async () => {
    const { outbox } = wireTwoPeerNetwork();
    const alice = await createPeer("alice");
    const bob = await createPeer("bob");
    await addContact(alice, bob, "bob");
    await addContact(bob, alice, "alice");
    await run(alice, "/group new team bob");
    await deliver(bob, must(outbox.shift()).envelope);
    const gid = must((await loadGroups(bob.executor))[0]).gid;
    expect(await bob.store.listKeys(`gmsg/${gid}/`)).toEqual([]);
    expect(bob.executor.unread.get(gid)).toBeUndefined();
  });

  it("will not apply an add that would push the roster past the cap", async () => {
    const { alice, bob, outbox, gid } = await teamOf();
    // Bob's copy of the group already holds the maximum.
    const full: Group = {
      gid,
      name: "team",
      members: [alice.uid, bob.uid, ...Array.from({ length: 30 }, (_, i) => `${"B".repeat(24)}${String(i).padStart(2, "0")}`)].sort(),
      createdAt: 1,
      active: true,
    };
    await bob.store.putJson(`group/${gid}`, full);
    const carol = await createPeer("carol");
    await addContact(alice, carol, "carol");
    await run(alice, "/group add team carol");
    // The add notice to bob is the second envelope (the first invites carol).
    const notice = must(outbox.find((e) => e.to === bob.uid)).envelope;
    await deliver(bob, notice);
    const after = must((await loadGroups(bob.executor))[0]);
    expect(after.members).toHaveLength(32);
    expect(bob.output.text()).toContain("maximum of 32");
  });
});

describe("a focused group stays focused (H11)", () => {
  it("is not replaced by the home view when a one-to-one message arrives", async () => {
    const { alice, bob, outbox } = await talkingPair();
    await run(alice, "/group new team bob");
    outbox.length = 0;
    await run(alice, "/group open team");
    const clears = alice.chrome.clears;
    await run(bob, "/chat alice psst");
    await deliver(alice, must(outbox.shift()).envelope);
    expect(alice.chrome.clears).toBe(clears);
    expect(alice.chrome.context).toContain("[group: team");
  });

  it("keeps the group line when a one-to-one timer change refreshes the context", async () => {
    const { alice, bob, outbox } = await talkingPair();
    await run(alice, "/group new team bob");
    outbox.length = 0;
    await run(alice, "/group open team");
    await run(bob, "/timer alice 1h");
    await deliver(alice, must(outbox.shift()).envelope);
    expect(alice.chrome.context).toContain("[group: team");
  });

  it("leaves no hidden group behind a home prompt after /remove all", async () => {
    const { alice, outbox } = await talkingPair();
    await run(alice, "/group new team bob");
    outbox.length = 0;
    await run(alice, "/group open team");
    alice.shell.lines.push("yes");
    await run(alice, "/remove all");
    expect(alice.executor.activeGroup).toBeNull();
  });
});

describe("/add (H12)", () => {
  it("refuses an alias another contact already uses", async () => {
    const { alice, bob } = await talkingPair();
    const carol = await createPeer("carol");
    await run(alice, `/add ${carol.uid} bob`);
    expect(alice.output.text()).toContain("[E510]");
    expect(must(alice.executor.contacts.get("bob")).uid).toBe(bob.uid);
  });

  it("keeps the disappearing timer when a contact is re-added", async () => {
    const { alice, bob } = await talkingPair();
    await run(alice, "/timer bob 1d");
    await run(alice, `/add ${bob.uid} bobby`);
    expect(must(alice.executor.contacts.get("bobby")).timerSeconds).toBe(86400);
  });
});

describe("stale redraws (H13)", () => {
  it("drops a queued conversation redraw once the user has typed again", async () => {
    const { alice } = await talkingPair();
    await run(alice, "/home");
    const clears = alice.chrome.clears;
    alice.executor.handle({ kind: "command", command: { name: "chat", target: "bob", message: undefined } });
    alice.executor.handle({ kind: "message", text: "typed straight away" });
    await alice.executor.idle();
    // The redraw that /chat queued would have wiped the echo of that line.
    expect(alice.chrome.clears).toBe(clears);
  });
});

describe("peer-supplied timers (H14)", () => {
  it("rejects a timer outside the range /timer can produce", () => {
    const encode = (tmr: unknown): Uint8Array => new TextEncoder().encode(JSON.stringify({ tmr, m: "x" }));
    expect(decodeAppPayload(encode(1e308))?.timerSeconds).toBeNull();
    expect(decodeAppPayload(new TextEncoder().encode('{"tmr":1e999,"m":"x"}'))?.timerSeconds).toBeNull();
    expect(decodeAppPayload(encode(1.5))?.timerSeconds).toBeNull();
    expect(decodeAppPayload(encode(3600))?.timerSeconds).toBe(3600);
  });

  it("does not sweep a message whose deadline was stored as null", async () => {
    const { alice, bob } = await talkingPair();
    const key = `msg/${bob.uid}/1`;
    await alice.store.putJson(key, { dir: "in", text: "keep me", ts: Date.now(), tmrExpiresAt: null });
    await purgeExpired(alice.executor);
    expect(await alice.store.getJson(key)).not.toBeNull();
  });
});

describe("contacts snapshot ordering", () => {
  it("persists the last of several overlapping contact saves", async () => {
    const { alice } = await talkingPair();
    const bob = must(alice.executor.contacts.get("bob"));
    const saves: Promise<void>[] = [];
    for (let i = 0; i < 5; i += 1) {
      const updated: Contact = { ...bob, alias: "bob", favourite: i % 2 === 0 };
      alice.executor.contacts.set("bob", updated);
      saves.push(saveContacts(alice.executor));
    }
    await Promise.all(saves);
    const stored = must(await alice.store.getJson<Contact[]>("contacts"));
    expect(stored.find((c) => c.uid === bob.uid)?.favourite).toBe(true);
  });
});
