import { afterEach, describe, expect, it, vi } from "vitest";

const DISCLOSURE = { enabled: true, panel_size: 1, candidate_models: ["openrouter/a/one"] };

function jsonResponse(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { "Content-Type": "application/json" },
  });
}

const TEST_ORIGIN = "http://localhost";
const NativeRequest = globalThis.Request;

class SameOriginRequest extends NativeRequest {
  constructor(input: RequestInfo | URL, init?: RequestInit) {
    super(typeof input === "string" ? new URL(input, TEST_ORIGIN).href : input, init);
  }
}

async function fetchDisclosureWith(response: Response) {
  vi.resetModules();
  vi.stubGlobal("Request", SameOriginRequest);
  vi.stubGlobal("fetch", vi.fn().mockResolvedValue(response));
  const { fetchAiReviewDisclosure } = await import("@/lib/api/client");
  return fetchAiReviewDisclosure();
}

afterEach(() => {
  vi.unstubAllGlobals();
});

describe("fetchAiReviewDisclosure", () => {
  it("returns the disclosure that the server sends", async () => {
    await expect(fetchDisclosureWith(jsonResponse(DISCLOSURE))).resolves.toEqual(DISCLOSURE);
  });

  it("rejects when the server answers with an error", async () => {
    await expect(fetchDisclosureWith(jsonResponse({ detail: "boom" }, 500))).rejects.toThrow(
      /HTTP 500/,
    );
  });

  it("rejects a 200 response that is not a disclosure", async () => {
    await expect(fetchDisclosureWith(jsonResponse({}))).rejects.toThrow();
  });

  it("accepts a disclosure that says the panel is off", async () => {
    const off = { enabled: false, panel_size: 0, candidate_models: [] };
    await expect(fetchDisclosureWith(jsonResponse(off))).resolves.toEqual(off);
  });

  it.each([
    ["a model id that is not text", { ...DISCLOSURE, candidate_models: [null] }],
    ["a panel that is on with no reader", { ...DISCLOSURE, panel_size: 0 }],
    ["a panel that is on with no candidate", { ...DISCLOSURE, candidate_models: [] }],
    ["a panel size that is not a whole number", { ...DISCLOSURE, panel_size: 1.5 }],
  ])("rejects %s", async (_case, body) => {
    await expect(fetchDisclosureWith(jsonResponse(body))).rejects.toThrow();
  });
});
