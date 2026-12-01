# NegroDroid — Universal Live Reverse Studio
Status: proposed product architecture, not implemented or homologated.
Recorded 2026-11-30 from the owner's design discussion.
Checkpoint: 117G.2 native JNI transport committed (b5ca3022e47913e0ac45547231dc881d1422e5a0); resume 117G.3 Java parser. Do not skip 117G.4–G.6 or 117H audit. No merge, public APK or OTA without separate approval.

## Product vision
A universal, deeply editable reverse-engineering workspace rather than an APK-only editor. Select an element in a running, authorized application and inspect its associated resource, code, symbol and runtime state; edit text, name, logo, colors, layout or a supported property and observe the result. Navigate in both directions between visual elements and recovered code. Offer expert-level byte, assembly, IR, semantic, resource and runtime views; do not restrict the product to a fixed menu of cosmetic changes. Preserve original artifacts and distinguish temporary preview, analysis annotations, reversible runtime changes and persistent rebuilt artifacts.

## Format families and adapters
- Android: APK, XAPK, APKS, DEX, ODEX, VDEX.
- Windows: PE EXE/DLL/SYS; .NET metadata and assemblies.
- Linux/Unix: ELF executables and SO libraries.
- Apple: Mach-O, DYLIB, IPA.
- Managed/portable: JVM JAR/CLASS, WASM, Python PYC, Electron ASAR.
- Raw/embedded: BIN, IMG, firmware; ZIP, TAR, 7Z and other containers.
These are target format families, not current support promises. A library, archive or driver is not necessarily an independently executable program. Format support is independent of execution, visual inspection, editing, rebuild and signing support. Each adapter must expose a capability matrix and return explicit unsupported states. Extend to future formats by versioned adapters.

## Workspace
Visual Studio (direct selection and property editing), Developer Studio (recovered code and symbols), Reverse Studio (static and semantic analysis), Runtime Studio (authorized debugging and inspection), Binary Studio (hex/assembly), Forensic Studio (read-only evidence), Firmware Studio (image and device-specific formats), Reconstruction Studio (validated rebuilding), Expert Studio (engine configuration), Plugin Studio (extension SDK).
Resources include fonts, localization, audio, video, images, animation and layout. Symbol aliases in the project are not equivalent to modifying actual binary identifiers; recovered pseudocode is not necessarily compilable original source.
Execution requires an appropriate guest OS/runtime/architecture. Prefer isolated disposable guests, explicit authorization, least privilege, no host credentials or implicit network access, user-controlled resource limits, snapshots, auditable diffs and rollback. Unsupported/opaque code stays unknown. Never silently bypass access controls, licensing, platform signatures or third-party protections; no signing-key extraction. Changes to an authorized artifact may need rebuild, signing with an authorized key and restart. No promise of universal hot reload. Preserve original hashes and distinguish observed execution from inferred semantics.

## Proposed roadmap (future scope, subject to audit and capability gates)
| Layer | Engine |
|---|---|
| 117 | Universal IR Engine (current) |
| 118 | Universal Decompiler Engine |
| 119 | Semantic Refactoring Engine |
| 120 | Universal Resource Intelligence |
| 121 | Binary Reconstruction Engine |
| 122 | Universal Runtime Engine |
| 123 | CPU Emulation Engine |
| 124 | Virtual OS Environment |
| 125 | Dynamic Analysis Engine |
| 126 | Universal Visual Inspector |
| 127 | Bidirectional Code Mapping |
| 128 | Live Modification Engine |
| 129 | Snapshot & Time Travel Debugger |
| 130 | Universal Format Plugin SDK |
| 131 | Universal Build & Export Engine |
| 132 | Advanced Automation Engine |
| 133 | Universal Live Reverse Studio |
| 134 | Integrated Intelligence Audit |

## Acceptance principles
Shared core with host-specific clients for Android, Linux, Windows and macOS when feasible. Separate parsers, lifters, format adapters, runtime providers, resource editors, semantic mapping, patch transactions, rebuilders and UI. Track exact artifact identity, provenance, mapping confidence, supported operations and replayable edits. Require real format fixtures, independently validated semantics, malformed-input and resource-bound tests, isolated integration tests and reproducible CI. No synthetic demonstration can substitute for actual execution evidence. Do not claim a universal guarantee or move future roadmap features into the current parser milestone.
