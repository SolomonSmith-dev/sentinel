import { describe, expect, it } from "vitest";
import {
  conditional,
  errorResponse,
  etagMatches,
  intParam,
  jsonWithEtag,
  readCapped,
  READ_HEADERS,
  SECURITY_HEADERS,
  sha256Hex,
  timingSafeEqualStr,
  TooLargeError,
  withSecurityHeaders,
} from "../src/http";

const streamOf = (...chunks: Uint8Array[]) =>
  new ReadableStream<Uint8Array>({
    start(controller) {
      for (const c of chunks) controller.enqueue(c);
      controller.close();
    },
  });

const bytes = (n: number, fill = 1) => new Uint8Array(n).fill(fill);

describe("errorResponse", () => {
  it("works without extra headers", async () => {
    const res = errorResponse(400, "bad_request", "nope");
    expect(res.status).toBe(400);
    expect(res.headers.get("content-type")).toBe("application/json; charset=utf-8");
    expect(await res.json()).toEqual({ error: "bad_request", message: "nope" });
  });

  it("returns a JSON error body with the status and merged headers", async () => {
    const res = errorResponse(429, "rate_limited", "slow down", { "retry-after": "30" });
    expect(res.status).toBe(429);
    expect(res.headers.get("content-type")).toBe("application/json; charset=utf-8");
    expect(res.headers.get("retry-after")).toBe("30");
    expect(await res.json()).toEqual({ error: "rate_limited", message: "slow down" });
  });
});

describe("sha256Hex", () => {
  it("matches the known digest of the empty string and of 'abc'", async () => {
    expect(await sha256Hex("")).toBe("e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855");
    expect(await sha256Hex("abc")).toBe("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
  });

  it("hashes a string and its UTF-8 bytes identically", async () => {
    const text = "héllo ✓";
    expect(await sha256Hex(text)).toBe(await sha256Hex(new TextEncoder().encode(text)));
  });

  it("always returns 64 lowercase hex characters", async () => {
    expect(await sha256Hex("x")).toMatch(/^[0-9a-f]{64}$/);
  });
});

describe("timingSafeEqualStr", () => {
  it("accepts equal strings, including empty", async () => {
    expect(await timingSafeEqualStr("secret-token", "secret-token")).toBe(true);
    expect(await timingSafeEqualStr("", "")).toBe(true);
  });

  it("rejects different strings of the same and of different length", async () => {
    expect(await timingSafeEqualStr("secret-token", "secret-tokeN")).toBe(false);
    expect(await timingSafeEqualStr("secret", "secret-token")).toBe(false);
    expect(await timingSafeEqualStr("", "x")).toBe(false);
  });

  it("is case sensitive and does not trim", async () => {
    expect(await timingSafeEqualStr("Token", "token")).toBe(false);
    expect(await timingSafeEqualStr("token ", "token")).toBe(false);
  });
});

describe("readCapped", () => {
  it("concatenates chunks in order", async () => {
    const out = await readCapped(streamOf(Uint8Array.of(1, 2), Uint8Array.of(3), Uint8Array.of(4, 5)), 100);
    expect([...out]).toEqual([1, 2, 3, 4, 5]);
  });

  it("returns an empty array for an empty stream", async () => {
    expect((await readCapped(streamOf(), 10)).byteLength).toBe(0);
  });

  it("accepts a body of exactly the cap", async () => {
    expect((await readCapped(streamOf(bytes(4), bytes(6)), 10)).byteLength).toBe(10);
  });

  it("throws TooLargeError one byte over the cap, even when split across chunks", async () => {
    await expect(readCapped(streamOf(bytes(5), bytes(6)), 10)).rejects.toBeInstanceOf(TooLargeError);
  });

  it("stops reading and cancels the source once the cap is passed", async () => {
    let cancelled = false;
    let pulls = 0;
    const source = new ReadableStream<Uint8Array>({
      pull(controller) {
        pulls++;
        controller.enqueue(bytes(8));
      },
      cancel() {
        cancelled = true;
      },
    });
    await expect(readCapped(source, 20)).rejects.toBeInstanceOf(TooLargeError);
    expect(cancelled).toBe(true);
    expect(pulls).toBeLessThan(10); // an endless source is not drained
  });
});

describe("etagMatches", () => {
  it("is false when either side is missing", () => {
    expect(etagMatches(null, '"a"')).toBe(false);
    expect(etagMatches('"a"', null)).toBe(false);
    expect(etagMatches("", '"a"')).toBe(false);
  });

  it("matches a strong tag exactly", () => {
    expect(etagMatches('"a"', '"a"')).toBe(true);
    expect(etagMatches('"b"', '"a"')).toBe(false);
  });

  it("treats weak and strong forms of the same tag as equal", () => {
    expect(etagMatches('W/"a"', '"a"')).toBe(true);
    expect(etagMatches('"a"', 'W/"a"')).toBe(true);
  });

  it("matches any tag in a comma list, ignoring spaces", () => {
    expect(etagMatches('"x" ,  "a" , "y"', '"a"')).toBe(true);
    expect(etagMatches('"x", "y"', '"a"')).toBe(false);
  });

  it("treats * as a match", () => {
    expect(etagMatches("*", '"a"')).toBe(true);
  });
});

describe("conditional and jsonWithEtag", () => {
  const url = "https://sentinel.test/api/devices";

  it("serves 200 with an ETag and the shared read headers when the client has nothing", async () => {
    const res = await jsonWithEtag(new Request(url), { a: 1 });
    expect(res.status).toBe(200);
    expect(res.headers.get("content-type")).toBe(READ_HEADERS["content-type"]);
    expect(res.headers.get("cache-control")).toBe(READ_HEADERS["cache-control"]);
    expect(res.headers.get("etag")).toMatch(/^"[0-9a-f]{32}"$/);
    expect(await res.json()).toEqual({ a: 1 });
  });

  it("derives the ETag from the body: same body same tag, different body different tag", async () => {
    const a1 = await jsonWithEtag(new Request(url), { a: 1 });
    const a2 = await jsonWithEtag(new Request(url), { a: 1 });
    const b = await jsonWithEtag(new Request(url), { a: 2 });
    expect(a1.headers.get("etag")).toBe(a2.headers.get("etag"));
    expect(a1.headers.get("etag")).not.toBe(b.headers.get("etag"));
  });

  it("answers 304 with no body when If-None-Match carries the current tag", async () => {
    const first = await jsonWithEtag(new Request(url), [1, 2, 3]);
    const etag = first.headers.get("etag")!;
    const second = await jsonWithEtag(new Request(url, { headers: { "if-none-match": etag } }), [1, 2, 3]);
    expect(second.status).toBe(304);
    expect(second.headers.get("etag")).toBe(etag);
    expect(second.headers.get("cache-control")).toBe(READ_HEADERS["cache-control"]);
    expect(await second.text()).toBe("");
  });

  it("answers 200 again once the body changes", async () => {
    const first = await jsonWithEtag(new Request(url), [1]);
    const stale = first.headers.get("etag")!;
    const next = await jsonWithEtag(new Request(url, { headers: { "if-none-match": stale } }), [1, 2]);
    expect(next.status).toBe(200);
  });

  it("conditional passes through a response that has no ETag", async () => {
    const res = new Response("x", { status: 200 });
    const out = conditional(new Request(url, { headers: { "if-none-match": "*" } }), res);
    expect(out).toBe(res);
  });
});

describe("intParam", () => {
  it("uses the default for undefined, empty and non-numeric input", () => {
    expect(intParam(undefined, 50, 1, 100)).toBe(50);
    expect(intParam("", 50, 1, 100)).toBe(50);
    expect(intParam("abc", 50, 1, 100)).toBe(50);
    expect(intParam("Infinity", 50, 1, 100)).toBe(50);
    expect(intParam("NaN", 50, 1, 100)).toBe(50);
  });

  it("truncates decimals toward zero, for negatives too", () => {
    expect(intParam("7.9", 50, 1, 100)).toBe(7);
    expect(intParam("-7.9", 0, -100, 100)).toBe(-7); // Math.floor would give -8
  });

  it("clamps to the min and the max", () => {
    expect(intParam("0", 50, 1, 100)).toBe(1);
    expect(intParam("-5", 50, 1, 100)).toBe(1);
    expect(intParam("101", 50, 1, 100)).toBe(100);
    expect(intParam("1e9", 50, 1, 100)).toBe(100);
  });

  it("keeps in-range values and the exact bounds", () => {
    expect(intParam("1", 50, 1, 100)).toBe(1);
    expect(intParam("100", 50, 1, 100)).toBe(100);
    expect(intParam("42", 50, 1, 100)).toBe(42);
  });
});

describe("withSecurityHeaders", () => {
  it("sets every security header and keeps status, body and existing headers", async () => {
    const res = withSecurityHeaders(new Response("hello", { status: 201, headers: { "x-keep": "1" } }));
    expect(res.status).toBe(201);
    expect(await res.text()).toBe("hello");
    expect(res.headers.get("x-keep")).toBe("1");
    for (const [name, value] of Object.entries(SECURITY_HEADERS)) expect(res.headers.get(name)).toBe(value);
  });

  it("overrides a weaker header already on the response", () => {
    const res = withSecurityHeaders(new Response("x", { headers: { "x-frame-options": "SAMEORIGIN" } }));
    expect(res.headers.get("x-frame-options")).toBe("DENY");
  });

  it("works on a response whose headers are immutable, keeping its status and location", () => {
    const frozen = Response.redirect("https://sentinel.test/next", 302);
    expect(() => frozen.headers.set("x-test", "1")).toThrow(); // proves the headers really are immutable
    const out = withSecurityHeaders(frozen);
    expect(out.status).toBe(302);
    expect(out.headers.get("location")).toBe("https://sentinel.test/next");
    expect(out.headers.get("x-content-type-options")).toBe("nosniff");
  });

  it("forbids framing and plugins in the CSP", () => {
    const csp = SECURITY_HEADERS["content-security-policy"]!;
    expect(csp).toContain("frame-ancestors 'none'");
    expect(csp).toContain("object-src 'none'");
    expect(csp).toContain("default-src 'self'");
  });
});
