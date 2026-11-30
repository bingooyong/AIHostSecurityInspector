# Frontend Development Guidelines

Package: frontend (frontend/); layer: local React + TypeScript console. A lockfile, lint/typecheck/test/build scripts, and isolated pages exist. This is not an enterprise web deployment, platform login, or Playwright-vs-production acceptance.

## Pre-Development Checklist

- [Directory structure](directory-structure.md): required before creating the frontend package.
- [Component guidelines](component-guidelines.md), [hooks](hook-guidelines.md), [state](state-management.md): required for UI work.
- [Quality](quality-guidelines.md) and [type safety](type-safety.md): required for any TypeScript.
- Read `docs/02-architecture/REPOSITORY-LAYOUT.md`, `docs/03-sdd` API/CLI contracts, and `docs/04-security/SECURITY-BOUNDARIES.md`. Do not copy Go authorization, rule evaluation, or approval decisions into the browser.

## Quality Check

HOSTSEC-34 is PARTIAL: local pages for assets/jobs/evidence/rules/approvals, plus lint/typecheck/test/build gates. Authorization remains in Go. Two Playwright tests against the real local loopback API/fixture passed under the pinned Node24.14.0 in continuation-2026-11-30/retry-2. Platform identity, real host scanning and production hosting remain unverified.

## Existing examples

Current frontend/src and tests/e2e/console.spec.ts consume the loopback API with server-side authorization. Use versioned `schemas/` and approved API contracts only. Skills/MCP clients live in `integrations/`, not in this UI.
