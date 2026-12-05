# Huayang OS · 花漾OS

Huayang OS is a self-hosted workbench for AI-assisted software development. It gives coding agents a searchable knowledge base so they can find project decisions, procedures, and supporting documents while they work.

## What works today

- **Find and verify project knowledge.** An agent can search for relevant documents, check that a procedure is current and applicable, and recheck references before delivering its work.
- **Resume interrupted background work.** Jobs keep their original IDs and status. If a response goes missing, the workbench keeps the original request available for follow-up.
- **Route models and track usage.** The workbench uses LiteLLM to route model requests and shows usage by model.

For example, before preparing a release, a coding agent can look up the current release procedure, check whether it applies to that project, and verify the reference again before delivery.

## What I want to build with Grok

I plan to add Grok as a separate route through LiteLLM and start with read-only Q&A over a small collection of Chinese technical documents. The workbench will retrieve relevant passages from public and synthetic sources and ask Grok to answer in Chinese with links to its evidence. When the material leaves the answer uncertain, the response should identify what is missing.

I’ll run the same questions through Grok and my current setup, including questions with outdated sources and questions the documents cannot answer. I’ll compare citation accuracy, unsupported claims, response time, and token use, then share reproducible examples and feedback with the Grok team.

## Development activity

Local Codex sessions on my development machine recorded at least **210 million non-cached input and output tokens** from November 5 through December 4, 2026 (UTC+8).

## Source code

The public snapshot contains the workbench UI and server, knowledge and background job handling, model routing, sample deployment configuration, and tests. The [local verification guide](docs/GETTING_STARTED.md) shows how to check the project with synthetic data.

The bundled RRSI files retain their [Apache 2.0 license](src/huayang_os/vendor/rrsi/LICENSE) and [upstream attribution](src/huayang_os/vendor/rrsi/UPSTREAM.json). WeKnora is an external dependency. License terms for Huayang OS source are separate from those third-party terms.
