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
