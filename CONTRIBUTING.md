# Contributing

Thanks for helping improve Defensive Log Analyzer.

## Before opening an issue

- Use the anonymized `sample-access.log` where possible.
- Remove hostnames, real IP addresses, credentials, tokens, query strings, and other sensitive data from logs and screenshots.
- Describe the expected result and the result you saw.
- Include your Python version and the command you ran.

## Before opening a pull request

- Keep the tool offline and dependency-free unless a change has a clear reason.
- Do not add active scanning, blocking, attribution, or automated response behavior.
- Add or update tests for changed behavior.
- Run `python -m unittest -v` and `python log_analyzer.py sample-access.log --threshold 3`.
- Update the README when commands or report fields change.

Contributions should support authorized, defensive log review. Never submit real private logs as examples.
