# Deployment and recovery

## Local installation

The reference environment is Windows 11 with WSL2 Ubuntu 24.04 LTS, an Intel Core i7-12700H, 40 GB RAM and an RTX 3060 Laptop GPU (6 GB VRAM). The expected checkout is `/home/cyber/projects/sentinel-ai`. Install Docker Compose v2 with WSL integration and follow the [README](../README.md) for first-time initialization. The current stack runs on CPU.

## Apply an approved update

1. Record the running commit, Docker context, Compose project name, mounted volume names and current configuration. Run from the existing checkout using the same Docker context, Compose project name and environment overrides.
2. Before updating, take a PostgreSQL dump, a consistent Redis backup, and copies of configuration, credentials and any uploaded files or bind-mounted data. Quiesce application writes if consistency across components is required. Store backups privately outside Git and verify recovery on an isolated stack.
3. Check out clean local `main`. Run the release update script with the full SHA that was reviewed and approved.

   ```sh
   bash scripts/update-local.sh --backup-verified <approved-commit-sha>
   ```

   For the first release containing this script, run the same checks and take the same backups, fetch GitHub main, then fast-forward to that reviewed SHA with `git merge --ff-only --no-overwrite-ignore <approved-commit-sha>` to make the script available.

The script checks the working tree, Docker and Compose configuration, fetches main, verifies the commit is on main and fast-forwards, rebuilds application images and waits for Compose to report services healthy or running. Compose reuses existing named volumes and the script reads the existing `.env`. The collector has a running-state check through Compose. Inspect its private logs and verify a synthetic scheduled sample when checking functional collector health.

## Recover a failed update

- Record the failed stage and previous SHA the script reports. Inspect `docker compose --env-file .env -f infra/docker/compose.yaml ps` and relevant logs locally. Keep logs and configuration private.
- If the build or health check failed, fix the cause and rerun against the same approved SHA. Stop writers if data may be inconsistent.
- To run older code, first establish that the prior version is compatible with migrations already applied. Check out the previous SHA in a separate worktree and use the original environment file, Docker context, explicit Compose project name and verified volume mapping. If a migration is incompatible, restore the verified backup to an isolated stack, validate it and plan cutover.
- Avoid `docker compose down -v`, volume pruning and deleting configuration during recovery.

## Production

Before rollout, validate TLS termination, secure session cookies, tenant isolation, least-privilege service accounts, off-host encrypted backups, restore drills, resource limits, alerting and approved migration procedures. Preserve private database and AI endpoints. The checked-in Compose file is the local baseline. Production topology and configuration require environment-specific review.
