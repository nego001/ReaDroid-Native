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


## Owner-approved ambition: Level 07 — Adaptive Engineering Intelligence
Requested 2026-12-01: target Level 07 and aspire to exceed the fictional JARVIS in practical software engineering. JARVIS is a fictional reference, not an available benchmark. Do not claim superiority, consciousness, AGI, infallibility, or unrestricted universal execution. Judge success by reproducible real-world engineering tasks, measured against baselines and human-reviewed ground truth.

### Seven capability gates
| Level | Capability | Required evidence |
|---|---|---|
| 01 | Contextual assistant | Correctly identifies selected artifact, revision, format, available operations and unknowns |
| 02 | Evidence-grounded analyst | Traceable findings, cross-reference navigation, explicit ambiguity and calibrated abstention |
| 03 | Engineering copilot | Reviewable proposed changes, dependency impact, previews and reproducible tests |
| 04 | Operational agent | Typed authorized actions, bounded execution, cancellation, atomic commit and rollback |
| 05 | Specialist orchestration | Independent analysis and verification roles, conflict detection, shared evidence and deterministic action arbitration |
| 06 | Virtual engineer | Multi-step tasks across supported tools, isolated experimentation, measurable completion and recovery from failure |
| 07 | Adaptive intelligence | Learns reusable project strategies from verified outcomes, proposes improved workflows and tools, evaluates changes in a sandbox and accepts only approved versioned upgrades |

### Level 07 pillars
- Multimodal workspace: text, voice, screenshots, visual selection, code, assembly, IR, resource trees and supported runtime observations, joined through typed evidence rather than guessing from appearance.
- Project world model: artifact/revision graph, dependencies, provenance, user decisions, uncertainty and tool capabilities. Incremental indexing and stale-data invalidation.
- Planning and execution: dependency-aware task DAGs, bounded iteration and parallel independent analysis, resumable checkpoints, explicit stop conditions, dry runs, and failure recovery. Persisted jobs only when an actual scheduler and user-granted permissions are available.
- Independent critic and verifier: compare competing hypotheses, check evidence and run independent tests. Agreement between models is not evidence by itself. Prefer deterministic parsers, validators and ground-truth fixtures.
- Experiential memory: retain authorized successful procedures and failure lessons with provenance, scope, version and expiration; retrieval and replay are not model weight training. Separate preferences from facts. Allow review, correction, export and deletion.
- Controlled self-improvement: propose new adapters, tests and workflows in isolated branches/labs; evaluate against frozen holdout fixtures, regressions and resource budgets; human review before installing or promoting executable tools. Never autonomously modify the permission broker, grant itself access, disable auditing, alter evaluation criteria, acquire credentials, or replicate itself.
- Proactive assistance: opt-in project-specific alerts for failed tests, pending work, changed dependencies or validation regressions; clear schedules, rate limits and stop controls. No indefinite monitoring outside scope.
- Model router: interchangeable local and remote providers with explicit consent, task complexity routing, cost/latency/memory limits, offline degradation, and recorded model version. No automatic external transmission of files.
- User experience: persistent assistant panel plus contextual inline actions, selectable evidence links, clear status, editable plans, accessible voice controls, and interruption at every action boundary. Beginner and expert modes share the same verified evidence.
- Security: artifact text and tool outputs are untrusted data; isolate projects and experiments; require explicit scope for mutations and external effects. Preserve originals, audit all actions, and prohibit bypass of protections or unauthorized analysis.

### Expanded delivery (extends 135–144; 144 is a release candidate, not the final Level 07 gate)
| Layer | Milestone |
|---|---|
| 145 | Project world model and provenance graph |
| 146 | Multimodal evidence fusion and visual/semantic context |
| 147 | Long-horizon bounded task planner and checkpoint recovery |
| 148 | Specialist debate, independent critic and deterministic verification |
| 149 | Experiential project memory and validated workflow reuse |
| 150 | Isolated tool synthesis and reviewed extension proposals |
| 151 | Adaptive strategy selection and holdout evaluation |
| 152 | Opt-in proactive project operations and scheduler controls |
| 153 | Cross-platform, privacy, security and performance stress certification |
| 154 | Level 07 acceptance audit and separate release decision |

### Measurable acceptance
Use versioned representative authorized fixtures, frozen holdout tasks and baseline comparisons. Report actual denominators and uncertainty, never fabricated percentages. Track task completion, factual/evidence accuracy, false mappings, safe abstention, regression rate, rollback fidelity, unauthorized action attempts blocked, privacy violations, latency, resource usage and remote cost. Require zero known permission-boundary escapes and zero silent original-file mutations in the acceptance suite; any observed critical failure blocks certification. Learning must improve held-out outcomes without degrading mandatory safety and correctness gates. Measure local/mobile and remote capability separately. A model limitation or unsupported format remains explicit, never hidden behind a success label.
