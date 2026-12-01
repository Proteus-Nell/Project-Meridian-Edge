// Transport-layer regressions from the codebase audit: acks are split to the
// server's per-request cap, and a replaced WebSocket can no longer touch the
// client that replaced it.

import { afterEach, describe, expect, it, vi } from "vitest";

import { ackMessages } from "../src/net/api";
import { WsClient } from "../src/net/ws";
import { ACK_MAX_IDS } from "../src/crypto/constants";

afterEach(() => {
  vi.unstubAllGlobals();
});

describe("ackMessages (H5)", () => {
  it("acknowledges a large backlog in slices the server accepts", async () => {
    const bodies: number[][] = [];
    vi.stubGlobal(
      "fetch",
      vi.fn((_path: string, init: { body: string }) => {
        bodies.push((JSON.parse(init.body) as { ids: number[] }).ids);
        return Promise.resolve(new Response(null, { status: 204 }));
      }),
    );
    const ids = Array.from({ length: 600 }, (_, i) => i + 1);
    await ackMessages("tok", ids);
    expect(bodies.map((b) => b.length)).toEqual([ACK_MAX_IDS, ACK_MAX_IDS, 600 - 2 * ACK_MAX_IDS]);
    expect(bodies.flat()).toEqual(ids);
  });
});

class FakeSocket {
  static readonly OPEN = 1;
  static instances: FakeSocket[] = [];
  readyState = FakeSocket.OPEN;
  sent: string[] = [];
  onopen: (() => void) | null = null;
  onmessage: ((event: { data: unknown }) => void) | null = null;
  onclose: (() => void) | null = null;
  constructor() {
    FakeSocket.instances.push(this);
  }
  send(data: string): void {
    this.sent.push(data);
  }
  close(): void {
    this.readyState = 3;
  }
}

describe("WsClient (H9)", () => {
  it("ignores every late event from a socket it already replaced", () => {
    FakeSocket.instances = [];
    vi.stubGlobal("WebSocket", FakeSocket);
    vi.stubGlobal("location", { protocol: "http:", host: "localhost" });
    const tokens: string[] = [];
    const closes: boolean[] = [];
    const client = new WsClient();
    const handlers = {
      onToken: (t: string) => tokens.push(t),
      onEnvelope: () => {},
      onClose: (intentional: boolean) => closes.push(intentional),
    };
    client.connect("first", handlers);
    client.connect("second", handlers);
    const [old, current] = FakeSocket.instances;
    // The replaced socket fires what it had queued.
    old?.onmessage?.({ data: JSON.stringify({ type: "token", token: "stale" }) });
    old?.onclose?.();
    expect(tokens).toEqual([]);
    expect(closes).toEqual([]);
    expect(client.isConnected()).toBe(true);
    current?.onmessage?.({ data: JSON.stringify({ type: "token", token: "fresh" }) });
    expect(tokens).toEqual(["fresh"]);
  });
});
