# SSH output, errors and cancellation evidence

## 1. Scope / Trigger

HOSTSEC-14/15/16/36/42 internal transport contract. Read SSH-FAILURE-CAPTURE-PLAN and ADR-010. Only authorized loopback laboratory execution is implemented; no real-host authorization, new command surface or platform readiness follows from these tests.

## 2. Signatures

- `ssh.Run(ctx, DialConfig) ([]byte, error)`: legacy compatibility; on failure returns nil output.
- `ssh.RunCaptured(ctx, DialConfig) (CommandResult, error)`.
- `CommandResult{Stdout []byte, ExitCode *int, OutputTruncated bool}`: untrusted output and execution failure are independent. stderr text is never returned.
- `InspectLocal(ctx, Request) (Result, error)`: preserves failure evidence using bounded local finalization, then returns cancellation/cleanup errors. No new CLI or external JSON fields.

## 3. Contracts

DialConfig.Timeout defaults30s, covers the network operation from dialing through handshake/session/command. A shorter parent deadline wins. Cancellation/deadline closes the owned connection and interrupts SSH IO. Read-only identity/known_hosts access remains governed by local regular-file and strict host-key checks; a cooperative context is not a hard OS IO deadline.

Stdout defaults8MiB (configured positive bound allowed), stderr1MiB; buffers retain at most their budgets and stop the connection on overrun. OutputTruncated is true if either stream exceeded its bound. Wait for SSH output copiers before taking the final snapshot; never read a bytes.Buffer concurrently with writers. ExitCode represents verified remote exit-status (zero on successful session.Run, nonzero from ssh.ExitError); nil means none was verified. A JSON body or remote exit0 is never a security PASS.

Errors must remain discoverable with errors.Is/errors.As: parent cancellation, deadline/ErrTimeout, ErrOutput, remote exit. Joined errors cannot contain peer stderr or raw sensitive result text. Legacy Run still drops failed output; new evidence consumers opt in explicitly.

At the controller boundary require exactly one supported Collector JSON document, no unknown/duplicate fields, exact requested module/current collector version, ordered TimeLayout timestamps, nonnil bounded arrays, empty peer raw_evidence_refs, record count within request limit, and coherent status/completeness. A peer cannot generate controller evidence IDs. Linux internal RawRefs are source-path hints; the standalone wire encoder explicitly removes those and states source file bytes are not preserved (ADR-011). Test with real module fixture outputs, not only hand-written empty-ref responses. Optional error_code must be a safe identifier. Output truncation, invalid JSON or invalid contracts produce local failure metadata, never trusted detection evidence.

A complete valid captured stdout is stored byte-for-byte as raw; normalized data records controller-observed failure/timeout/cancellation even if peer claimed success. These views have independent hashes. Raw status and normalized status may differ for this reason and must not be silently reconciled by rewriting the original. Failed collection cannot SupportsDetection; integrity verification only proves bytes match the manifest, source authenticity remains unverified.

Before store/network activity bind SSH address/transport/user/port to the selected authorized asset. Caller authentication and AuthRef/KnownHostsRef resolution remain unimplemented in this lab API; host_id is a request label, not remote identity attestation. RawSummary, fixed warnings and limitations state untrusted SSH peer bytes/source authenticity unverified, or local failure metadata without peer raw bytes.

Each module-result persistence starts with a detached cleanup context limited5s, not a first write on the cancelled parent followed by a same-ID retry. Parent cancellation prevents additional collection, rules, tools, AI and report generation. After observing cancellation, reuse this ONE cleanup context for the current and ALL pending module writes, manifest, verification and index; do not restart a five-second budget per step. Persist current and not-started modules' failure metadata, then manifest/verification/index; return original cancellation joined with any cleanup error. Previously persisted objects are not overwritten. Verify aggregates all object checks per evidence before setting its integrity state; any object mismatch/missing wins over later valid objects. Failure metadata without raw/hash remains unverified and must still pass GetMetadata/Validate after reopening; manifest.OK only verifies the declared objects, not complete collection. DB marking errors are returned. Failed cleanup is not evidence of complete persistence; local filesystem operations may outlast cooperative deadlines. No unbounded background cleanup or continuing scan under WithoutCancel.

## 4. Validation & Error Matrix

| Condition | Required outcome |
|---|---|
| missing trust/identity, non-loopback or root policy | reject, no command/output evidence |
| handshake/command stalls without parent deadline | cfg.Timeout stops network wait; deadline classification |
| valid JSON with nonzero remote exit | exact raw retained, normalized failed/partial, error retained |
| output overrun | bounded prefix + OutputTruncated + ErrOutput; no JSON promotion |
| missing/wrong module/version, unknown/duplicate field, trailing document | local failed/unavailable metadata |
| peer raw evidence refs or inconsistent success/complete | reject result |
| parent cancelled after module return | no next dispatch; detached local failure finalization; original error |
| cleanup storage/manifest failure | joined failure; never claim durable success |

## 5. Good / Base / Bad Cases

Good: inspect error and validate captured bytes separately, keep failure state and exact raw bytes. Base: legacy caller uses Run and receives no failed output. Bad: ignore execution error because stdout contains a success JSON, or marshal the demoted structure and call it remote raw evidence.

## 6. Tests Required

Go synthetic127.0.0.1 SSH/TCP peers with generated temporary keys, strict mismatch/auth rejection, configured-only handshake/runtime deadlines, parent cancellation, bounded stdout/stderr and stable exit status. Use race tests. Inject a non-global collector/transport seam for orchestration tests; reopen temporary SQLite/evidence store and compare exact original bytes plus failed normalized status, all cancelled/skipped modules, manifest integrity and no rule/tool/report side effects. Include cleanup failure joined with cancellation. Full local gates preserve earlier failure logs. Real SSH/lab accounts, dual-architecture runtime, remote CI and enterprise acceptance remain separate.

## 7. Wrong vs Correct

Wrong: `ClientConfig.Timeout` on a manually created connection proves NewClientConn has a deadline. Correct: derive the operation context, set the owned connection deadline, and close it on cancellation.

Wrong: cancel parent, call Put(parent), then retry the same evidence ID. Correct: use the bounded local persistence context from the first write and return any actual storage failure.
