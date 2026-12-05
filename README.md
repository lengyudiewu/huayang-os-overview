# Huayang OS · 花漾OS

Huayang OS is a self-hosted workbench for AI-assisted software development. It gives coding agents a searchable knowledge base so they can find project decisions, procedures, and supporting documents while they work.

## What works today

- **Find and verify project knowledge.** An agent can search for relevant documents, check that a procedure is current and applicable, and recheck references before delivering its work.
- **Resume interrupted background work.** Jobs keep their original IDs and status. If a response goes missing, the workbench keeps the original request available for follow-up.
- **Route models and track usage.** The workbench uses LiteLLM to route model requests and shows usage by model.

For example, before preparing a release, a coding agent can look up the current release procedure, check whether it applies to that project, and verify the reference again before delivery.

## Source code

The public snapshot contains the workbench UI and server, knowledge and background job handling, model routing, sample deployment configuration, and tests. The [local verification guide](docs/GETTING_STARTED.md) shows how to check the project with synthetic data.

The bundled RRSI files retain their [Apache 2.0 license](src/huayang_os/vendor/rrsi/LICENSE) and [upstream attribution](src/huayang_os/vendor/rrsi/UPSTREAM.json). WeKnora is an external dependency. License terms for Huayang OS source are separate from those third-party terms.

## Grok Builders application

I plan to use Grok to continue developing Huayang OS in two areas.

- **Build the project knowledge base.** Use Grok to review how the workbench imports documents, tracks sources and versions, and checks that agents have current evidence before they deliver work. Turn review findings into small fixes and regression tests.
- **Research recursive self-improvement (RSI).** Use Grok to investigate reproducible engineering problems and propose focused changes. Compare each candidate with the current workflow on the same tasks and acceptance checks, then review the results before adopting it.

### First Grok-assisted review

I used Grok to review the [knowledge-use validation code](src/huayang_os/flow.py#L1108-L1123). Grok proposed a regression test matrix. I ran six checks against the published function with synthetic records, and all six passed. They covered changed versions, changed content, sources that are eligible for reference only, lookup failures, and a valid control. This run verified existing behavior.

My Codex usage summary reports **113.34 billion cumulative tokens**.
