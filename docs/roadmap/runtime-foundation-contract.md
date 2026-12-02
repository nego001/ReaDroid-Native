# NegroDroid — 122 Universal Runtime Engine

Status: design only; implementation gated on 121H. Frozen reconstruction head: ae0e7c48686a6174cd0ca7b2d5fa7f5e6b9c9721 (PR #55). This planning branch is deliberately separate. No merge, release, APK or OTA. Preserve Negresco Intelligence Level 07 roadmap.

## Scope and non-goals
Runtime means observed execution through an explicitly admitted provider for an owned or otherwise authorized artifact. Static inspection, predicted behavior and a successful admission decision are not execution. Do not execute arbitrary imported files on the host, impersonate unsupported guest environments, bypass licensing/protections, or infer authorization from a file path. No host credentials, implicit network, injection into third-party processes, or automatic elevation. Initially use only controlled benign fixtures and disposable isolated environments.

## 122A — typed admission contract (proposed)
- Artifact descriptor: immutable bounded artifact snapshot, stable identity tied to exact bytes and revision, independently inspected format and architecture, artifact role (application/library/archive/unknown); unknown facts remain unknown.
- Target descriptor: guest OS, CPU architecture, executable format, runtime ABI, provider identifier and capability version. An archive/library is not a launchable application merely because its format is recognized.
- Authorization: explicit project scope, artifact identity, approved operation, provider, and bounded limits. No authorization from untrusted binary metadata. Revocation/expiry invalidate admission; no silent fallback.
- Policy: positive bounded CPU/wall-clock, memory, output, process count and I/O budgets; no network, host filesystem, credentials or privileged access by default. Unsupported enforcement is rejection, not a warning.
- Capability report: supported tuples of format/architecture/guest/ABI, isolation and enforceable limits; unknown capabilities fail closed. A claim from a provider must not be confused with independently verified isolation.
- Admission verdict: Denied (authorization/policy), Unsupported (format/target), Unavailable (provider not ready), or Planned (contract satisfied). Planned carries artifact, authorization and capability revision identity; never reports observed execution. No launcher in 122A.
- Bounded deterministic input checks; exact tuple matching; reject duplicates/ambiguity and invalid limits; no implicit host architecture assumption.

## Evidence and state
Planning and runtime observations are separate types. Later lifecycle: Created -> Admitted -> Starting -> Running -> Exited/Failed/Cancelled; terminal states immutable. A real launch receipt is required before Running. Events carry session identity, monotonic sequence, source and coverage. Missing observations are unknown, not success. No fabricated output from static analysis. Reject stale revisions and reused receipts; bounded history and safe cleanup.

## Delivery
| Stage | Required work |
|---|---|
| 122A | Admission types, policy and deterministic rejection tests; no launch |
| 122B | Provider inventory and explicit host/guest/format capability detection |
| 122C | Lifecycle state machine, cancellation, timeouts and terminal receipts |
| 122D | Disposable isolated provider; demonstrable enforcement with benign fixtures |
| 122E | Bounded read-only memory observations inside owned sessions, explicit gaps |
| 122F | Bounded typed event transport and loss reporting |
| 122G | Session ownership, stale-handle rejection, cleanup and resource accounting |
| 122H | Independent isolation and authorization audit; failure/cleanup tests |
| 122I | Cross-platform certification; distinguish parser contracts from actual guest execution evidence |

## Acceptance matrix
- Exact format/CPU/OS/ABI tuple accepted only as a plan; mismatches, unknown architecture and libraries rejected.
- Missing/revoked/stale authorization, wrong artifact revision, provider mismatch and unsupported limit enforcement rejected.
- Zero/out-of-range budgets, duplicate capabilities, unavailable provider and malformed artifact fail closed.
- Later provider: real benign fixture prints a known marker and exits with expected code; timeout/cancellation terminate owned execution and clean up; enforce output and memory bounds; verify no host credential/filesystem/network access; negative controls show isolation tests actually exercise enforcement. No production artifact execution until provider verified.
- Cross-platform results recorded separately. Unsupported hosts may pass contract tests but must not be counted as working execution providers.
- No automatic execution or modification by future assistant. Assistant can consume typed evidence and propose authorized actions only through the runtime broker.
