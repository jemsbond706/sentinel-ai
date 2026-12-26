# Required test suites must run

Draft P1 QA change, 2026-12-26. A green `unittest` result alone can include skipped tests, so it is not proof that a mandatory integration suite actually ran.

`python -m tests.run_required <test-module> [...]` uses the ordinary Python `unittest` loader and runner. It fails on an empty suite, a skipped test or class setup, a skipped subtest, an expected failure, an unexpected success, an assertion/error, or a mismatch between planned and executed test counts. Its final summary states `planned`, `run`, `skipped` and `expected_failures`. It does not change any product permission, configuration, integration target or test fixture.

The existing Integrations workflow now calls this wrapper for `tests.test_drivers_real` (all three server matrix groups) and `tests.test_model_real` (both local-model matrix jobs). No new CI job, service, external request or model is added. These are isolated CI servers and generated data, not evidence that a customer device or production system works. On #77 `dc342a1`, before this change, each server group ran 11 tests and each model job ran 3 tests with `OK` and no skips. SHA-specific CI verification of the new wrapper is still pending.

Local verification (from `apps/api`, using standard-library synthetic fixtures):

```bash
python -m unittest tests.test_run_required -v
python -m tests.run_required tests.test_run_required
python -m py_compile tests/run_required.py tests/test_run_required.py
```

All eight local tests passed. The cases include success, method/class/subtest skip, expected failure, unexpected success, assertion/error and empty suite. The CLI summary was `planned=8 run=8 skipped=0 expected_failures=0`.

**Remaining:** the foundation workflow `ci.yml` still uses ordinary discovery, including documented conditional skips for missing DB/model prerequisites. Its dedicated live PostgreSQL suite can use the same wrapper after the active #68 workflow changes are reconciled. The current draft deliberately does not edit that shared workflow or the existing central changelog (#73). Browser zero-skip enforcement outside the existing monitoring check is also separate work. Do not blanket-ban skips in optional discovery or count them as real tests; require zero skips only in explicitly mandatory suites.

**Draft changelog entry:** explicit no-skip gate for existing mandatory driver and local-model integration jobs, with offline synthetic regression tests.
