import { render, screen } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";

import App from "@/App";
import * as client from "@/lib/api/client";

afterEach(() => {
  vi.restoreAllMocks();
});

describe("App AI review disclosure", () => {
  it("tells the visitor which AI models read a submission before any scan", async () => {
    vi.spyOn(client, "fetchAiReviewDisclosure").mockResolvedValue({
      enabled: true,
      panel_size: 1,
      candidate_models: ["openrouter/a/one"],
    });

    render(<App />);

    expect(await screen.findByText("AI models read your submission")).toBeInTheDocument();
    expect(screen.getByText("openrouter/a/one")).toBeInTheDocument();
    const headline = screen.getByText("AI models read your submission");
    const runScan = screen.getByRole("button", { name: /Run scan/ });
    expect(
      headline.compareDocumentPosition(runScan) & Node.DOCUMENT_POSITION_FOLLOWING,
    ).toBeTruthy();
    expect(runScan).toHaveAccessibleDescription("AI models read your submission");
  });

  it("falls back to a warning when the disclosure cannot be loaded", async () => {
    vi.spyOn(client, "fetchAiReviewDisclosure").mockRejectedValue(new Error("offline"));

    render(<App />);

    expect(await screen.findByText("AI models may read your submission")).toBeInTheDocument();
  });
});
