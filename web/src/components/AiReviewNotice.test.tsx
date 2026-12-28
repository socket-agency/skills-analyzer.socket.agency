import { render, screen } from "@testing-library/react";
import { describe, expect, it } from "vitest";

import { AiReviewNotice } from "@/components/AiReviewNotice";

describe("AiReviewNotice", () => {
  it("names how many models read a submission and lists every candidate", () => {
    render(
      <AiReviewNotice
        state={{
          status: "known",
          disclosure: {
            enabled: true,
            panel_size: 2,
            candidate_models: ["openrouter/a/one", "openrouter/b/two", "openrouter/c/three"],
          },
        }}
      />,
    );

    expect(screen.getByRole("status")).toHaveTextContent("AI models read your submission");
    expect(screen.getByText(/passes through OpenRouter, a third-party service/)).toBeInTheDocument();
    expect(screen.getByText(/with none of these files is not sent to AI models/)).toBeInTheDocument();
    expect(screen.getByText(/the single file that you upload/)).toBeInTheDocument();
    expect(screen.getByText(/Downloading SARIF runs the scan again/)).toBeInTheDocument();
    expect(screen.getByText(/to 2 of these\s+third-party AI models/)).toBeInTheDocument();
    expect(screen.getAllByRole("listitem").map((item) => item.textContent)).toEqual([
      "openrouter/a/one",
      "openrouter/b/two",
      "openrouter/c/three",
    ]);
  });

  it("does not mention OpenRouter when no candidate is routed through it", () => {
    render(
      <AiReviewNotice
        state={{
          status: "known",
          disclosure: { enabled: true, panel_size: 1, candidate_models: ["direct/a/one"] },
        }}
      />,
    );

    expect(screen.queryByText(/OpenRouter/)).not.toBeInTheDocument();
  });

  it("says that no AI model reads a submission when AI review is off", () => {
    render(
      <AiReviewNotice
        state={{
          status: "known",
          disclosure: { enabled: false, panel_size: 0, candidate_models: [] },
        }}
      />,
    );

    expect(screen.getByRole("status")).toHaveTextContent("No AI model reads your submission.");
    expect(screen.getByText(/checked against OSV\.dev/)).toBeInTheDocument();
    expect(screen.queryByRole("listitem")).not.toBeInTheDocument();
  });

  it("warns that AI models may read a submission when the check failed", () => {
    render(<AiReviewNotice state={{ status: "unknown" }} />);

    expect(screen.getByText("AI models may read your submission")).toBeInTheDocument();
    expect(screen.getByText(/checked against OSV\.dev/)).toBeInTheDocument();
  });

  it("shows a pending line while the check is running", () => {
    render(<AiReviewNotice state={{ status: "loading" }} />);

    expect(screen.getByRole("status")).toHaveTextContent(
      "Checking whether AI models read submissions. Until this check finishes, assume that they do.",
    );
    expect(screen.getByText(/checked against OSV\.dev/)).toBeInTheDocument();
  });
});
