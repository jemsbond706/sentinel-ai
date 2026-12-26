# Offline component and license inventory

Draft change for enterprise QA, 2026-12-26. No runtime permission, API, database or dependency changes.

From an existing checkout, with Python 3.12 (no package installation or internet required):

```bash
cd apps/api
python -m sentinel_api.component_inventory --root ../.. > /tmp/nazar-components.json
python -m unittest tests.test_component_inventory -v
```

The output uses a basic CycloneDX 1.5 JSON structure (schema validation by an external validator is still pending). It counts every npm lockfile v3 package entry separately, including nested versions, platform-optional and development entries, and all exact Python pins in the API runtime and development manifests. It does not emit registry URLs, local root paths, credentials, or raw license texts. Unsupported lockfile/workspace entries and Python requirement forms fail rather than disappearing silently.

License information is a **declaration**, not a legal review or permission to redistribute. npm labels come from `package-lock.json`; Python pins without installed metadata have an explicit `unknown` license status. Short license labels, including `UNLICENSED`, are reported as declared, not approved. The inventory never chooses a license for a component. The `nazar:source`, `nazar:scope` and `nazar:license-status` properties state provenance. `runtime-or-optional` is not proof that a package is loaded at runtime.

When using the project's already prepared, isolated Python environment, the optional flag includes installed packages and available short license metadata without importing or installing the packages:

```bash
python -m sentinel_api.component_inventory --root ../.. --installed-python > /tmp/nazar-components-installed.json
```

The installed environment is reported as-is; unpinned/transitive or different-version distributions are marked `environment-only`. A license is attached to a declared pin only when the installed package name and version match. Do not run that flag in an unrelated shared environment. Keep generated inventories private until reviewed.

QA snapshot at `a54cf42`: 423 npm lock entries and 19 exact Python pins (17 runtime, 2 development), 442 unique component references. All 423 npm entries have a short declared license label; the 19 Python pins remain unknown without installed metadata. Six synthetic unit tests and Python compilation passed locally. These are manifest counts, not a deployed asset count.

**Remaining release work:** enumerate exact production Python transitives from the final image, system packages, base image digests, bundled assets/model weights, source notices and third-party integrations; confirm license expressions and obligations with their actual distribution files; perform independent schema validation and a final release SBOM review. This inventory is not a vulnerability scanner or a certification of license compliance. The existing `INTEGRATION_MATRIX.md` remains the separate source for external adapter licensing status.

**Draft changelog entry:** added offline, deterministic manifest-based component inventory with license provenance and synthetic regression tests. The central changelog is intentionally not edited in this draft because #73 already changes it.
