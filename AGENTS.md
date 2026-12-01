# AGENTS.md

Repo-level instructions for coding agents working on ThreatFeed.

## Branches and PRs

`develop` is protected: the `Lint`, `Tests` and `Docker image` checks must pass
before a merge, and direct pushes are rejected — for admins too, so a token
acting as the owner is bound by the same rule. Commit on a feature branch
(`git checkout -b <topic>`), push it, open a PR with `gh` and let CI go green
before merging. Pushing straight to `develop` wastes a round trip: GitHub will
refuse it.

## Agent skills

### Issue tracker

Issues and specs live in GitHub Issues on `RubenDelgadoPareja/threatfeed`,
managed with the `gh` CLI. See `docs/agents/issue-tracker.md`.

### Triage labels

Default five-role vocabulary: `needs-triage`, `needs-info`, `ready-for-agent`,
`ready-for-human`, `wontfix`. See `docs/agents/triage-labels.md`.

### Domain docs

Single-context: `CONTEXT.md` and `docs/adr/` at the repo root, created lazily
by `/domain-modeling`. See `docs/agents/domain.md`.
