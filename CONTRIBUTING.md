# Contributing to Vanguard

Start with a small change that can be reviewed using the example rules. Please describe the expected result, the actual result, and how you tested your change. For security reports use [the private reporting instructions](SECURITY.md).

## Where to work

| Area | Source | Useful tests |
| --- | --- | --- |
| Package reading and character physics | `MHUR_Scanner.py` | `tests/test_skin_audit.py`, `tests/ue_fixtures.py` |
| Live Guard and session handling | `MHUR_Scanner.py`, `server.py` | `tests/test_identity.py`, `tests/test_lobby_health.py` |
| Dashboard, downloads and lobby limits | `server.py` | `tests/test_site.py`, `tests/test_abuse_limits.py` |
| Windows release packaging | `build_client.py` | `tests/test_release_secret.py`, `tests/test_rules_split.py` |

## Before a pull request

1. Create a branch from `main`. Keep your change focused on one issue.
2. Use generated packages from `tests/ue_fixtures.py` and synthetic players. Include a regression test for the expected behavior and, where possible, a harmless case that should remain clear.
3. Run `python -m unittest discover -s tests` from the repository root with the server requirements installed. On Windows you can also set `$env:VANGUARD_TEST_NATIVE = "1"` in PowerShell to enable the temporary-file and signature checks.
4. Review the diff for local paths, private credentials and player data. Do not upload real player scans, game assets, cheat samples, lobby links, private rules or production settings. When reporting false positives, share only the minimum details needed to reproduce the issue.
5. Include the operating system, Python version, tests run and any skipped checks in the pull request. Identify anything that still needs a live match or organizer review.

## Maintaining the public release

Keep the example rules usable for tests and separate from tournament settings. Review changes that affect the data sent to hosts, deployment, or the release process with another maintainer. Check the Windows file version and publish its SHA-256 alongside each release. Test a fresh public checkout before announcing the update.
