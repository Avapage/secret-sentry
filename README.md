# secret-sentry

[![CI](https://github.com/Avapage/secret-sentry/actions/workflows/ci.yml/badge.svg)](https://github.com/Avapage/secret-sentry/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/Avapage/secret-sentry)](https://github.com/Avapage/secret-sentry/releases)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)
[![Python](https://img.shields.io/badge/python-3.10%2B-blue.svg)](pyproject.toml)
[![Redaction](https://img.shields.io/badge/output-redacted-green)](https://github.com/Avapage/secret-sentry)

**Catch secrets before they reach git history.** secret-sentry scans a folder for private keys, cloud and platform tokens, and credential assignments, and reports file and line with the value redacted, so the report itself is safe to share.

## Use

```bash
secret-sentry .           # scan before you commit
secret-sentry src --json  # machine readable
```

Example:

```text
config.txt:3 [AWS access key] AKIA...
1 potential secrets found
```

Detects PEM private keys, AWS access keys, GitHub tokens, Slack
tokens, and generic `api_key = "..."` style assignments. Exits 1 when
anything is found, so it drops straight into a pre-commit hook or CI
step. It is a safety net, not a guarantee: rotate anything it finds,
do not just delete the line, because history remembers.

## Install

```bash
pip install git+https://github.com/Avapage/secret-sentry
```

Or download the wheel from the [latest release](https://github.com/Avapage/secret-sentry/releases).

Standard library only. No network, no token, read-only.

## License

MIT
