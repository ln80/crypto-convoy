/** takeLinkKey (§3.5, D-22): the fragment is read, validated, and removed from the address bar and history, unless a valid key is kept. */
import { describe, expect, it } from "vitest";
import { takeLinkKey } from "../../src/browser/index.js";

function browser(url: string) {
  const calls: unknown[][] = [];
  const location = { href: url, hash: url.includes("#") ? url.slice(url.indexOf("#")) : "" };
  const history = { state: { page: 1 }, replaceState: (...args: unknown[]) => void calls.push(args) };
  return { location, history, calls };
}
const key = "1" + Buffer.alloc(32, 5).toString("base64url");

describe("takeLinkKey", () => {
  it("returns the key and removes the fragment, keeping the history state", () => {
    const b = browser(`https://app.example/s/team-1/item-1#${key}`);
    expect(takeLinkKey(b)).toBe(key);
    expect(b.calls).toEqual([[{ page: 1 }, "", "https://app.example/s/team-1/item-1"]]);
  });

  it.each([
    ["an unknown prefix", "2" + key.slice(1), "UNSUPPORTED_VERSION"],
    ["a short key", "1abc", "MALFORMED_RECORD"],
  ])("removes the fragment even for %s", (_, value, code) => {
    const b = browser(`https://app.example/s#${value}`);
    expect(() => takeLinkKey(b)).toThrow(expect.objectContaining({ code }));
    expect(b.calls).toHaveLength(1);
  });

  it("with keep, returns a valid key and leaves the address as it is", () => {
    const b = browser(`https://app.example/s/team-1/item-1#${key}`);
    expect(takeLinkKey({ ...b, keep: true })).toBe(key);
    expect(b.calls).toEqual([]);
  });

  it("with keep, still removes an invalid value", () => {
    const b = browser("https://app.example/s#1abc");
    expect(() => takeLinkKey({ ...b, keep: true })).toThrow(expect.objectContaining({ code: "MALFORMED_RECORD" }));
    expect(b.calls).toEqual([[{ page: 1 }, "", "https://app.example/s"]]);
  });

  it("with kind inbox, takes a public key or the hash of one (§15.4), which no other page does", () => {
    const hash = "3" + key.slice(1);
    for (const value of [key, hash]) {
      const b = browser(`https://app.example/i/inbox-1#${value}`);
      expect(takeLinkKey({ ...b, kind: "inbox" })).toBe(value);
      expect(b.calls).toHaveLength(1);
    }
    for (const [value, kind, code] of [
      [hash, undefined, "UNSUPPORTED_VERSION"], [hash, "share", "UNSUPPORTED_VERSION"],
      ["2" + key.slice(1), "inbox", "UNSUPPORTED_VERSION"], ["3abc", "inbox", "MALFORMED_RECORD"],
    ] as const) {
      const b = browser(`https://app.example/i/inbox-1#${value}`);
      expect(() => takeLinkKey({ ...b, ...(kind ? { kind } : {}), keep: true })).toThrow(expect.objectContaining({ code }));
      expect(b.calls).toHaveLength(1);
    }
  });

  it("with kind share, takes a share's secret (D-71), kept or not", () => {
    const secret = "2" + key.slice(1);
    const b = browser(`https://app.example/s/share-1#${secret}`);
    expect(takeLinkKey({ ...b, kind: "share", keep: true })).toBe(secret);
    expect(b.calls).toEqual([]);
    expect(takeLinkKey({ ...b, kind: "share" })).toBe(secret);
    expect(b.calls).toEqual([[{ page: 1 }, "", "https://app.example/s/share-1"]]);
  });

  it.each([
    ["an item key", key, "UNSUPPORTED_VERSION"],
    ["a short secret", "2abc", "MALFORMED_RECORD"],
  ])("with kind share, refuses and removes %s, even with keep", (_, value, code) => {
    for (const keep of [false, true]) {
      const b = browser(`https://app.example/s/share-1#${value}`);
      expect(() => takeLinkKey({ ...b, kind: "share", keep })).toThrow(expect.objectContaining({ code }));
      expect(b.calls).toHaveLength(1);
    }
  });

  it("returns null and touches nothing without a fragment", () => {
    const b = browser("https://app.example/s");
    expect(takeLinkKey(b)).toBeNull();
    expect(b.calls).toEqual([]);
  });
});
