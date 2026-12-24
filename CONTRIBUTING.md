# Contributing to ARGUS

[Русская версия](CONTRIBUTING.ru.md)

Thank you for contributing. Before you start, read the [README](README.md) and
the [security policy](SECURITY.md). Keep real events, personal data, tokens and
passwords out of issues, pull requests and test fixtures.

## Changes

1. Describe the problem and expected behavior in an issue first. For bug fixes,
   include an anonymized sample event or steps to reproduce the problem.
2. Keep pull requests small and explain their impact on event ingestion,
   investigations and upgrades. Add ClickHouse schema changes as a new,
   idempotent file in `clickhouse/migrations/`. Leave applied migrations intact.
3. For rule changes, add test events and expected matches in `fixtures/` and
   `rules/tests/`. For behavior changes, add a test that reproduces the bug or
   covers the relevant scenario.
4. Update `docs/manual.md` whenever settings change. For user-facing behavior
   changes, add `changes/unreleased/<branch>.md` using the format in
   `changes/unreleased/README.md`. Update `CHANGELOG.md` only at release time
   using `scripts/changelog-release.sh`. Run it from a clean working tree with
   the fragments committed. CI checks this. Keep `.env` and local data out of
   pull requests.
5. Work on a separate branch and open a pull request against `main`. This
   applies to people and agents. On the free GitHub plan, the `protect-main`
   ruleset does not apply while the repository is private, so contributors
   follow this by agreement. A hook in `.claude/settings.json` guards against
   accidental pushes to `main` by Claude Code.

## Review

Claude Code automatically reviews pull requests against `main` through
`.github/workflows/claude-review.yml`. It leaves inline findings marked P1
(data loss, security or crashes) or P2, plus a summary. Resolve P1 findings
before merging. Address P2 findings with a fix or an explanation in the
thread. A push to the pull request branch starts a new review. Draft and fork
pull requests are excluded from automatic review.

## Local checks

```sh
make test
make check
make lint
```

For the console, run `cd web && npm test && npm run lint && npm run typecheck`.
The live ClickHouse tests (`tests/*-ch.test.ts`) run when
`ARGUS_TEST_CLICKHOUSE_URL` is set. For a specific Go module, run
`cd collector && go test ./...`, or use the same command in `engine`,
`policyd`, `mcp` or `triage`.

Run `./scripts/argus rules test` to test the rules. After starting a local stack
with `make up-dev && make demo`, run `./scripts/api-smoke.sh` to check the
console API contract for agents. CI also builds images and runs
`./scripts/e2e.sh` on pushes to `main`. That script starts the stack from
scratch, replays events, checks incidents and runs the same smoke test. See
the testing section in `docs/manual.md` for the test layers. When you change
an `/api/*` route, update `api/openapi.yaml` as well.

## Compatibility

A new release must read the previous release's data and configuration without
manual database changes. If a table rebuild or pause in writes is needed,
include a plan for the upgrade, rollback and data-integrity checks.
