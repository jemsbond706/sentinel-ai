# Instructions for coding agents — Nazar

Read [the master plan](docs/MASTER_PLAN.md), [roadmap](docs/ROADMAP.md) and [implementation status](docs/PROGRESS.md). Preserve existing functionality and the full product roadmap. Ask the owner before changing security, budget or product scope. Use Uzbek Latin for progress and questions. Code and technical documentation may be in English.

1. Inspect the working tree, local commits, remote branches and open pull requests. Preserve existing edits and check for secrets before staging or publishing.
2. Fetch GitHub main and create or reuse the appropriate feature branch. Reconcile diverged work without deleting commits or rewriting published history.
3. Implement the requested change and run lint, build, security and automated tests. Record exact results and any unavailable checks.
4. Update relevant technical documentation and record shipped changes in the changelog.
5. Commit with a descriptive message, push the feature branch, and open or update its pull request. Open new PRs as drafts. Never force-push or automatically merge unreviewed changes into main.
6. Verify GitHub Actions for the published revision and report the branch, commit hash, PR URL and results.

Keep credentials, customer data, private network settings, uploads, model weights, database contents, sensitive assessment results, private logs and Docker volumes outside Git. Follow [security requirements](docs/SECURITY.md). Keep releases deployable on the supported WSL2/Docker Compose stack with existing configurations and data. Use mock fixtures for automated tests. Obtain owner approval before external deployment, purchases or billable API calls.
