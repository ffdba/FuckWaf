# Security Policy

FuckWaf is intended only for authorized security testing.

## Scope

Use the project only when:

- The target is owned by you or explicitly included in an authorized engagement.
- Request volume and testing windows have been approved.
- State-changing, upload, command execution, and authentication tests are allowed.

Every network command requires the explicit `--authorized` flag.

## Sensitive Data

Do not commit:

- Cookies, CSRF tokens, authorization headers, or API keys.
- Raw requests from production systems.
- Captured responses containing personal or confidential data.
- Runtime output under `runs/` or `lab/runs/`.

The repository `.gitignore` excludes common sensitive artifacts, but contributors are responsible for reviewing changes before committing.

## Reporting Vulnerabilities in FuckWaf

Please report security issues privately to the repository maintainer instead of opening a public issue with exploit details.

