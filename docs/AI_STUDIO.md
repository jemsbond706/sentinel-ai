# AI Studio development workflow

Both the authenticated queue and manual GitHub Actions dispatch use the same Plan and Build workflows on the default branch. The Studio dashboard is a separate Sites project. Updating these workflows does not deploy the dashboard.

## Submit and approve

1. Describe the desired behavior, constraints and expected examples in AI Studio or run **AI Studio 1** as the repository owner. Use synthetic examples only. Requests, generated content, summaries and run artifacts may be visible to repository readers. Never submit credentials, customer information or private logs.
2. Codex inspects source read-only and writes a standalone Claude Code prompt with an Uzbek summary, numbered acceptance criteria, tests and rollback. Claude checks it against the request and source. A rejected plan gets one revision and another review. Open questions or a second rejection stop the run. Read the Plan summary, answer any questions in a new request and replan.
3. Read the exact specification before approving in Studio. For manual use, supply the successful Plan run ID and confirmation to **AI Studio 2**. Use a fresh plan after a default branch change or artifact expiry (14 days). Queue approvals also bind the run attempt.
4. Claude Code edits the approved scope using file tools. A fresh checkout validates and stages the patch. Read-only Codex compares the original request, approved prompt, staged changes and tests. Find the per-criterion verdict in the GitHub run summary. A negative review allows one Claude repair and a full second Codex audit. Unresolved defects block publication. For a prompt mismatch, correct the request and replan.
5. Only the publisher job can push the approved candidate and open a draft PR. Review the diff and require passing CI on that revision before manual merge. AI review does not execute test code. Check that CI actually started for bot-created PRs.

## Configuration and verification

Keep model credentials in GitHub Actions secrets. Codex uses OPENAI_API_KEY. Claude uses CLAUDE_CODE_OAUTH_TOKEN when configured, otherwise ANTHROPIC_API_KEY. Model access, quota and permission for Actions to create PRs are required. Running the real workflow may incur provider charges and requires owner approval.

With the API development dependencies installed, run the following offline from the repository root.

```sh
python -m unittest discover -s .github/ai-studio -v
actionlint .github/workflows/*.yml
```

These checks use mock responses and a temporary Git repository. They do not verify provider accounts or dispatch a live task. To roll back, revert the workflow change through a reviewed PR, restore matching Studio labels and request a fresh plan.
