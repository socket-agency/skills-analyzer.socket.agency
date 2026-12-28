import { AlertTriangle, Bot, Loader2, ShieldCheck } from "lucide-react";

import type { AiReviewDisclosure } from "@/lib/api/client";

export type AiReviewState =
  | { status: "loading" }
  | { status: "unknown" }
  | { status: "known"; disclosure: AiReviewDisclosure };

export const AI_REVIEW_HEADLINE_ID = "ai-review-headline";

const CAUTION_PANEL_CLASS =
  "flex items-start gap-3 rounded-md border border-caution/40 bg-caution/10 p-4 text-sm leading-relaxed text-ink";
const QUIET_LINE_CLASS = "flex items-start gap-2 font-mono text-xs leading-relaxed text-muted";
const ICON_CLASS = "mt-0.5 size-4 shrink-0 text-caution";
const OPENROUTER_MODEL_PREFIX = "openrouter/";
const SENT_FILE_SENTENCE =
  "The file is the text that you paste, the single file that you upload, or the SKILL.md, AGENTS.md or CLAUDE.md of a zip or repository. A zip or repository with none of these files is not sent to AI models.";
const DEPENDENCY_LOOKUP_SENTENCE =
  "Names and versions of the dependencies that your submission lists are checked against OSV.dev.";

function Headline({ children }: { children: string }) {
  return (
    <p id={AI_REVIEW_HEADLINE_ID} role="status" className="font-semibold">
      {children}
    </p>
  );
}

export function AiReviewNotice({ state }: { state: AiReviewState }) {
  if (state.status === "loading") {
    return (
      <div className={QUIET_LINE_CLASS}>
        <Loader2 className="mt-0.5 size-3.5 shrink-0 animate-spin" aria-hidden />
        <div>
          <p id={AI_REVIEW_HEADLINE_ID} role="status">
            Checking whether AI models read submissions. Until this check finishes, assume that
            they do.
          </p>
          <p>{DEPENDENCY_LOOKUP_SENTENCE}</p>
        </div>
      </div>
    );
  }

  if (state.status === "unknown") {
    return (
      <div className={CAUTION_PANEL_CLASS}>
        <AlertTriangle className={ICON_CLASS} aria-hidden />
        <div>
          <Headline>AI models may read your submission</Headline>
          <p className="mt-1 text-muted">
            We could not check whether AI review is on. Assume that one file is sent to third-party
            AI models. {SENT_FILE_SENTENCE} Do not submit a file that you are not allowed to share
            with them.
          </p>
          <p className="mt-2 text-muted">{DEPENDENCY_LOOKUP_SENTENCE}</p>
        </div>
      </div>
    );
  }

  const { enabled, panel_size: panelSize, candidate_models: candidateModels } = state.disclosure;

  if (!enabled) {
    return (
      <div className={QUIET_LINE_CLASS}>
        <ShieldCheck className="mt-0.5 size-3.5 shrink-0 text-scan" aria-hidden />
        <div>
          <p id={AI_REVIEW_HEADLINE_ID} role="status">
            No AI model reads your submission.
          </p>
          <p>{DEPENDENCY_LOOKUP_SENTENCE}</p>
        </div>
      </div>
    );
  }

  const passesThroughOpenRouter = candidateModels.some((modelId) =>
    modelId.startsWith(OPENROUTER_MODEL_PREFIX),
  );

  return (
    <div className={CAUTION_PANEL_CLASS}>
      <Bot className={ICON_CLASS} aria-hidden />
      <div className="min-w-0">
        <Headline>AI models read your submission</Headline>
        <p className="mt-1 text-muted">
          Each scan sends one file to {panelSize} of these third-party AI models:
        </p>
        <ul className="mt-2 space-y-1 font-mono text-xs text-ink">
          {candidateModels.map((modelId) => (
            <li key={modelId} className="break-all" translate="no">
              {modelId}
            </li>
          ))}
        </ul>
        <p className="mt-2 text-muted">{SENT_FILE_SENTENCE}</p>
        <p className="mt-2 text-muted">
          {passesThroughOpenRouter
            ? "The file passes through OpenRouter, a third-party service, on its way to these models. "
            : null}
          Downloading SARIF runs the scan again, with a new pick of models. Do not submit a file
          that you are not allowed to share with these companies.
        </p>
        <p className="mt-2 text-muted">{DEPENDENCY_LOOKUP_SENTENCE}</p>
      </div>
    </div>
  );
}
