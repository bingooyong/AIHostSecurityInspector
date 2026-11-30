# HOSTSEC-46 design — bounded text security log audit

Use the existing collector.Request/Result contract and log_analysis module. The implementation exposes no source/path/time/regex/shell flag. standard has a closed 24-hour window ending at Now; deep/IR remain refused by the standalone entry until their approval integration is implemented.

Read only fixed files under an independently anchored os.Root for var/log. Reject symlinks/nonregular files; final open is no-follow/nonblocking and stat identity checked. Keep one aggregate 1MiB input budget, 128KiB per file tail, 12,000 lines, 8KiB line and 256 event caps. Record tail truncation, read races and parse failures; parse RFC3339, audit epoch and syslog/dpkg timestamps with explicit year/timezone caveat.

Export fixed event categories/outcomes, UTC timestamps, line SHA256, hashed actor/peer and source statistics. Never export original log text or command args. The read digest does not preserve original source bytes. Unsupported binary journald/compressed rotations and unproven time-window continuity keep the module PARTIAL; no readable text source yields NOT_AVAILABLE. These remain collection states, never security PASS.

The first implementation supports text auth.log/secure, audit/audit.log, syslog/messages, kern.log and dpkg.log. A live root additionally uses the fixed journalctl adapter in `journal.go`; rooted fixtures never execute it. Native journal bytes are not preserved, the latest-2000 selection and retention are explicit partial coverage, and no maintenance flags are accepted. True deep expansion, clock-source attestation, compressed rotations, live dual-architecture verification and raw-source evidence persistence remain follow-ups and prevent full HOSTSEC-46 completion.
