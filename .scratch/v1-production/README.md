# Sentinel v1.0.0 drafts

GitHub issue creation did not run. These files are the spec and the tickets, ready to publish. Do not open a pull request while five pull requests are already open (23, 24, 28, 29, 30).

The `needs-info` label was not created. The other four triage labels already exist.

| File | Title | Label |
| --- | --- | --- |
| `issues/00-spec.md` | Spec: Sentinel v1.0.0 (private production, seed-only public demo, runbook) | ready-for-agent |
| `issues/01-path-to-production.md` | Path to production: deploy target, settings, health check | ready-for-agent |
| `issues/02-runbook.md` | Production runbook: deploy, roll back, monitor, on-call | ready-for-agent |
| `issues/03-seed-demo.md` | Seed-only public demo on a second deployment | ready-for-agent |
| `issues/04-publish-demo-url.md` | Publish the seed-only demo URL | ready-for-human |
| `issues/05-detection-eval.md` | CI runs the synthetic detection eval | ready-for-agent |
| `issues/06-security-changelog.md` | SECURITY.md and CHANGELOG for 1.0.0 | ready-for-agent |
| `issues/07-release.md` | v1.0.0 tag and GitHub release | ready-for-human |

Publish the spec first, then each ticket with `--parent` set to the spec. Then set each "Blocked by" line as a GitHub blocked-by link. Replace the parent line in each ticket with the spec number.
