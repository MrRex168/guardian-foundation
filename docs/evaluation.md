# Evaluate the installed library

In the clean environment from [installation](installation.md), use the extracted examples and tests with no source import path. Some subprocess checks disable site initialisation. Supply only the installed packages and the directory containing examples and tests. For strongest isolation copy these two folders into a fresh empty working directory first.

```sh
site=$("$PY" -I -c 'import sysconfig; print(sysconfig.get_path("purelib"))')
PYTHONPATH="$site:$PWD" "$PY" -B -m unittest discover -s tests -v
```

Require a successful exit with no skipped checks. Investigate missing imports, failures and timeouts. Never copy historical demos or relax checks. The tests use fictional records, temporary stores and supervised children. The case in test_extensions.py called test_conformance runs check(app, workflow, "team", probes) on a supported map and an unavailable term. It deliberately checks that the wrong source fails. Include both conditions in your own fixtures.

For evaluation use Case and report(cases, outcomes), then gate(cases, baseline, candidate). Freeze identities and expected outcomes before running. Keep provenance, failures and exclusions visible. Reject incompatible, incomplete or critically failing evidence. Local checks do not replace independent evaluation, language review or accessibility review.
