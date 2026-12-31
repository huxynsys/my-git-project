# GitHub 365

GitHub 365 runs genuine daily project health checks, records the results in a dated Markdown report, and transparently attributes automated report commits to `github-actions[bot]`.

## What it checks

- Discovers npm projects, including nested packages backed by a `package-lock.json`
- Installs npm dependencies once per lockfile root with `npm ci`
- Runs only configured npm test and lint scripts
- Checks production npm vulnerabilities and outdated dependencies
- Validates Python syntax without installing or changing dependencies
- Detects Python dependency manifests, tests, and Ruff configuration
- Parses GitHub Actions workflow YAML when PyYAML or Ruby's YAML parser is available
- Redacts common credential patterns from captured failure output

Missing tools, manifests, tests, and lint scripts are reported as `SKIPPED`, never as successful checks. Failed checks are recorded as `REVIEW` before the workflow fails.

## Schedule

`.github/workflows/daily-maintenance.yml` runs every day at **11:17 PM Pakistan Standard Time** (`18:17 UTC`). It can also be started manually with **Actions → GitHub 365 - Daily Maintenance → Run workflow**.

## Reports and commits

Reports are written to `maintenance-reports/YYYY-MM-DD.md` using the `Asia/Karachi` calendar date. A content fingerprint prevents another run with the same results from rewriting the report or creating a duplicate commit.

When a report changes, the workflow commits only that report using:

- Name: `github-actions[bot]`
- Email: `41898282+github-actions[bot]@users.noreply.github.com`

## Run locally

```bash
python scripts/daily_maintenance.py
```

A local run may execute configured project commands such as `npm ci`, tests, lint, and dependency audits. Review the script before running it in an untrusted repository.

## Repository setup

In GitHub, open **Settings → Actions → General → Workflow permissions**, select **Read and write permissions**, and save. Branch protection or repository rules must also permit the Actions bot to push report commits.

Dependabot currently monitors GitHub Actions. Add npm or pip entries to `.github/dependabot.yml` after corresponding dependency manifests are committed.
