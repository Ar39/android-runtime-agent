# Proposed Phase 2 — Capability Framework

This document is a scope proposal only. No Phase 2 implementation is included in Phase 1.

## Objective

Introduce a deterministic, schema-driven framework for describing and executing **fixed, reviewable runtime capabilities** on an existing Runtime Session. Preserve the Hermes + local Python Runtime architecture and all Phase 1 identity/safety invariants.

## Proposed work items

1. **Capability Contract**
   - Stable capability ID, version, description, required Session states, supported Android/Frida ranges, timeout, output JSON Schema, and evidence metadata.
   - Explicit prerequisites and degradation reasons; unknown support must remain unknown.
   - Pydantic models plus exported JSON Schemas and compatibility rules.

2. **Capability Registry**
   - Register a small allowlisted set of built-in foundational collectors.
   - Validate registrations and reject duplicate IDs, arbitrary code paths, model-generated modules, and undeclared side effects.
   - No LLM-generated Frida Script or generic shell capability.

3. **Execution Lifecycle**
   - `REQUESTED → VALIDATING → RUNNING → SUCCEEDED | FAILED | UNSUPPORTED | CANCELLED`.
   - Server-side lookup of the existing bound Session and repeated device/package/PID checks.
   - Per-capability timeout, cancellation, resource cleanup, and structured errors.
   - Concurrency rules preventing conflicting operations on one Session.

4. **Evidence Envelope**
   - Execution ID, capability ID/version, Session ID, start/end timestamps, status, output, collection errors, and evidence provenance.
   - Local atomic JSON persistence and restart recovery without claiming incomplete execution succeeded.
   - Redaction and size limits for logs and collected content.

5. **Initial Non-vulnerability Capabilities**
   - Re-read selected process runtime metadata;
   - collect bounded logcat entries for the explicitly bound PID when supported;
   - inspect declared, read-only runtime properties needed to determine later capability support.
   - These are infrastructure examples for Phase 2 planning, not vulnerability checks and not implemented now.

6. **API and Hermes Adaptation**
   - Fixed endpoints to list capability descriptors, execute an allowlisted capability by ID, read execution status, and cancel where supported.
   - Fixed-purpose Hermes tools with strict schemas; no arbitrary capability source, shell, script, or arguments that become commands.
   - Skill guidance for prerequisites, partial evidence, and cleanup.

7. **Verification**
   - Contract, registry, lifecycle, timeout, cancellation, recovery, redaction, and API/Plugin tests.
   - Live evidence for every newly enabled capability on explicitly selected test apps.

## Phase 2 exclusions

- Vulnerability scanning, exploitation, autonomous test planning, or automatic exploit selection (Phase 3).
- Arbitrary JavaScript/Frida Script, Root/anti-debug/pinning bypass, automatic Frida Server management, or device configuration changes.
- Default scanning of every installed app or collection of unrelated private app data.
- A new Agent Framework, MCP Server, or large dependency stack without a documented need.

## Entry criteria

Phase 2 should begin only with the Phase 1 API, Session identity checks, cleanup, tests, and Hermes evidence working. Each proposed capability needs a separate security review and an explicit minimal data-collection purpose before implementation.
