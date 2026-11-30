# Operator memory pilot and offline capture import

## 1. Scope / Trigger

Explicit owner-authorized singlehost quick or standard pilot, no root/public policy relaxation for existing products. Read AUTHORIZED-MEMORY-PILOT-PLAN and its actual execution report; real target/capture/keys never belong in Git.

## 2. Signatures

- `python3 scripts/collect_authorized_pilot.py --plan ABS_PRIVATE_PLAN`: operator-only fixed transport, not exposed as an Agent/MCP/API execution tool.
- `hostsec report-capture --file CAPTURE --host ID --scan-id ID --collector-sha256 SHA --out NEW_ABS_DIR --json`.
- `orchestrator.ReportPilotCapture(ctx, PilotCaptureRequest) (PilotCaptureSummary, error)`; quick uses `pilot-capture-v1.schema.json` and seven modules, standard uses `pilot-capture-v2.schema.json` and ten real modules. Virtual vulnerability and baseline assessments remain unavailable rather than fake Collector modules.

## 3. Contracts

Private plan exact endpoints/identity/pin/artifacthash/profile/IDs/expiry(max15min) from trusted localoperator context; rootrequires explicituserinstructionforcurrenthost andplanflag, this is not cryptographicenterpriseapproval. Quick has seven closed modules; standard has ten closed modules, sequential,40s/module/300s total,2MiBstdout/1MiBstderr/8MiBbinary; exactED25519pin withglobalkeys/DNS/controlreuse off. All3pipesincludingstdin deadline-aware. RemotePython-I-B-S loader verifiesdigest/ELF/length, createssealedmemfd andexecutesfixedargv/minimalenv. It contains no hostfilesystem write/install/remediation operation; OSlogin/atime sideeffects are not zero-state attestation.

Capture holds exact structuredresponsebytes ascanonicalbase64, exit_code requirednullable(-255..255), truncated/error independentlyfail, PID0..2^31-1hintonly. Go validates regularprivate24MiBfile, allfields/duplicates/labels/chronology/base64/profile-specific module IDs before freshoutputMkdir. Missingmodules become unavailable; validpeer success witherror/null exit neverpromotes. StrictinnerCollectorvalidation remains. Envelope labels/hash/times are not sourceproof.

Evidence/rules/report sharedcore, no network/AI inimport. RawisreceivedJSON, notoriginalsourcefilebytes. Newdir0700/data0600/nooverwrite. Summaryonlycounts/path/readinessfalse, never rawrecords/argv/secrets. PID neverautomaticallyexcludes a finding. PhysicalIO deadline/aggregateRSS/realhostsourceauth/enterpriseidentity remainincomplete.

## 4. Validation / Error Matrix

| Input | Outcome |
|---|---|
| unknown/duplicateplanfield, badkeypin/digest/expiry/mode | reject before SSH |
| root without explicit targetuserexception | no authorized execution |
| peer neverreadsstdin or floodsoutput | bounded localchild cleanup andTIMEOUT/OUTPUT_LIMIT, no remote businesskill |
| malformed/crosshost/crossscan/hashcapture, symlink/FIFO | genericerror beforeoutputcreation |
| nonzero/null exit, error ortruncated validJSON | failed/timeout metadata, noSupportsDetection |
| existingoutdir | reject, no overwrite |
| partial/missingbaseline | UNKNOWN, no securitypass |

## 5. Good / Base / Bad

Good: actual7fixturemoduleoutputs useproductionwirehelper andstrictconsumer withrealSQLite/reopenSHA. Base: offline unsignedcapture is explicitlyuntrusted. Bad: permit arbitrarySSHcommand/code/path/argv, use rawpeerrefs ascontrollerIDs, printargv/logs, call capturelabels signedsourceproof orsilentlyrelaxlabguards.

## 6. Tests Required

Python invalidplan/pin/files/expiry, fixedloader digest/seals/argv mock, stdinbackpressure/outputcap/timeout/fatal-authstop/privacy. Go actual7fixturecapture through evidence/rules/report +reopenhash/privatepermissions; duplicate/casealias/unknownfield/base64/nullExit/missingentry/binding/Chronology/overwrite/privacy negatives. CI includespilot-transport; physicalhostacceptance separate fromfixture andE2E.

## 7. Wrong vs Correct

Wrong: copy fullcontroller tohost or constructShellscanner frompeertext. Correct: pinned dedicatedCollector in fixedclosedmemfdtransport, sharedGo core handles results.

Wrong: allSSH exit0 means hostsecure. Correct: preserve modulecomplete/partial/unknown state andfirst-scanbaselinegaps; reportlimitations andhumanreview.
