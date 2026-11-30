# Database

The first offline asset/planning commands do not open a database. Current fixture/lab inspection and local application flows use the pinned modernc.org/sqlite driver plus immutable filesystem evidence; see STORAGE-SDD and the actual storage/evidence packages. Do not infer enterprise persistence acceptance from local tests.

SQL uses bound values and versioned migrations. Evidence objects are written before DB metadata; cancellation or disk failure can leave recoverable orphans, so do not retry an interrupted Put with the same evidence ID and claim atomicity. Module-result persistence may use a narrowly scoped detached cleanup deadline after cancellation, never a fresh scanning authorization. Verify actual DB rows, manifest and object bytes after reopening the store; an in-memory success is insufficient.

No auto-upgrade of external production databases. PostgreSQL remains a platform-stage choice; production migrations require separate authorization and recovery evidence. Add dependencies only for an authorized task, pinned with checksums, license and relevant tests.
