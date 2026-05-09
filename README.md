# secretsniff

Source-code secret scanner. Find AWS keys, GitHub tokens, JWTs, RSA private
keys, and high-entropy strings before they reach a commit.
Rust core, Python frontend.

## What it catches

| Detector | Pattern |
|---|---|
| AWS_ACCESS_KEY | `AKIA…` 20-char keys |
| GITHUB_TOKEN | `ghp_/gho_/ghu_/ghr_/ghs_…` |
| SLACK_TOKEN | `xox[baprs]-…` |
| STRIPE_KEY | `sk_live_/sk_test_/pk_live_/pk_test_…` |
| JWT | three url-safe base64 segments |
| RSA_PRIVATE_KEY | `-----BEGIN RSA PRIVATE KEY-----` marker |
| SSH_PRIVATE_KEY | `-----BEGIN OPENSSH PRIVATE KEY-----` marker |
| GENERIC_API_KEY | `api[_-]?key\s*[=:]\s*"…"` style assignments |
| HIGH_ENTROPY | strings ≥ 32 chars with Shannon entropy ≥ 4.5 bits/char |

This is meant for **detection in source code**: it flags findings with
file/line/column rather than rewriting the input.

## Install

```bash
pip install secretsniff
```

## 30-second quickstart

```python
from secretsniff import Scanner

source = open("config.py").read()
for finding in Scanner().scan(source):
    print(f"{finding.kind} at line {finding.line}: {finding.matched[:20]}…")
```

For bulk scanning across files:

```python
files = [(p, open(p).read()) for p in paths]
results = Scanner().scan_many(files, parallel=True)
for path, findings in zip(paths, results, strict=True):
    if findings:
        print(f"{path}: {len(findings)} finding(s)")
```

## License

Dual-licensed under MIT or Apache-2.0.
