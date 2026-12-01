# Publishing to GitHub

This directory is already a Git repository with an initial commit on `main`.

## Create the Remote Repository

Create an empty GitHub repository. Do not initialize it with a README, license, or `.gitignore`.

Repository description:

```text
Authorized WAF differential testing with parser-visibility mapping, adaptive payload evolution, campaign evidence, and red/blue reporting.
```

Suggested topics:

```text
security, waf, penetration-testing, http, http2, fuzzing, differential-testing, python, security-testing
```

## Push

```bash
cd <path-to-FuckWaf>
git remote add origin https://github.com/<your-account>/FuckWaf.git
git push -u origin main
```

## Before Making the Repository Public

Run:

```bash
git status
git ls-files
git diff --cached
```

Confirm that no real target requests, cookies, CSRF tokens, authorization headers, API keys, or runtime evidence are present.

`.gitignore` excludes:

- `runs/`
- `lab/runs/`
- `*.http`
- `*.curl`
- `*.log`
- `*.pid`
- `secret.txt`
- browser and Python cache artifacts

## Release Tag

Optional:

```bash
git tag -a v0.21.1 -m "FuckWaf 0.21.1"
git push origin v0.21.1
```

