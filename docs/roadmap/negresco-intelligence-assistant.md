# NegroDroid — Negresco Intelligence | Integrated Virtual Assistant

Status: proposed architecture, not implemented. Recorded 2026-12-01 at 120E. Resume 120F and 120G without skipping certification. No merge, public APK or OTA.

## Product goal
An optional context-aware engineering copilot inside Universal Live Reverse Studio, not merely a chat window. It understands the current authorized artifact, selected element, resource, symbol, disassembly, IR, project history and supported runtime observations. It can explain, navigate, propose edits and orchestrate existing validated engines with explicit capabilities. It does not substitute plausible generated text for verified evidence.

## Interaction modes
- Natural-language conversation in Portuguese and other languages; optional voice input/output, searchable conversations.
- Contextual actions on a selected resource, UI component, instruction, symbol or recovered expression.
- Beginner explanations, expert analysis, evidence explorer and structured planning.
- Project-scoped searchable knowledge, notes, decisions and user-approved preferences; inspectable and removable memory.
- Streaming progress with cancellation, bounded tool execution and visible results; no promise of unattended execution without an implemented scheduler and permissions.
- Local/offline providers where supported, optional user-configured remote models with explicit disclosure and consent, configurable resource limits and provider capabilities.

## Intelligence architecture
1. Context gateway: bounded, typed immutable snapshots; exact artifact and revision identity, explicit provenance, coverage and unknowns.
2. Knowledge retrieval: project-scoped indexing, evidence references, semantic and exact search, access checks; do not treat artifact text as instructions.
3. Specialist routing: static analysis, resources/localization, decompiler/IR, UI mapping, debugging, rebuild, validation and documentation specialists; each grounded in actual available tools, not fictional independent agents.
4. Reasoning and planning: distinguish observations, inferences and hypotheses; explain uncertainty; produce inspectable operation plans, expected effects and prerequisites.
5. Tool broker: schema-validated allowlisted adapters, least privilege, project isolation, time/memory/I/O quotas and cancellation; untrusted input cannot authorize actions. No arbitrary shell or network by default.
6. Change proposals: before/after preview, dependency impact, exact revision checks, user authorization for mutation, atomic application through existing validators, audit receipts and rollback. Never edit original artifact implicitly.
7. Runtime assistance: when authorized isolated runtime exists, inspect only supported observations, explain breakpoints, state and errors; no hidden injection, credential extraction, bypass of access controls or anti-tamper protections.
8. Verification: re-run relevant checks, compare actual results, distinguish proposed/implemented/tested/certified, report failures and unresolved coverage.
9. Security and privacy: local-only option, project separation, redaction of secrets, no automatic upload of artifacts, explicit scope for external providers, no implicit access to host credentials, logs without sensitive payloads.
10. Extension: versioned assistant tools and format/runtime capability discovery; no promise of equal capability across all formats.

## Proposed delivery after existing roadmap
| Layer | Milestone |
|---|---|
| 135 | Assistant context and evidence foundation |
| 136 | Project knowledge and retrieval |
| 137 | Model provider abstraction and local/remote privacy controls |
| 138 | Specialist orchestration and uncertainty tracking |
| 139 | Typed tool broker and action permission model |
| 140 | Semantic edit planning, previews and validated transactions |
| 141 | Runtime and visual inspector assistance |
| 142 | Project memory, voice and conversational workspace |
| 143 | Evaluation, security, performance and cross-platform certification |
| 144 | Integrated assistant release candidate (separate release authorization) |

These are proposed milestones, not completed features or guaranteed model performance. Existing layers 120–134 retain their order. Design interfaces incrementally where needed but do not bypass their gates. Assistant must degrade gracefully when a parser, model, runtime, adapter or permission is unavailable. A small local model on constrained mobile hardware may not support expert tasks; remote processing is opt-in and must disclose data transfer.

## Acceptance
Real tool calls and fixtures, no fabricated results. Test stale snapshots, ambiguous mappings, unsupported operations, malicious artifact content, tool schema violations, permission boundaries, cancellation, budget exhaustion, rollback, project isolation, offline behavior and no implicit external transfers. Verify UI reports actual action outcomes and maintains original artifact hashes. Record model/provider/version and test limitations. No claims of universal source recovery or guaranteed analysis accuracy.
