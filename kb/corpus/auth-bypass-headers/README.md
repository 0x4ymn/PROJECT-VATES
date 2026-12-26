# Header Manipulation Response Size Checker

A Python asynchronous tool to test HTTP headers and detect **authentication bypass / access control** issues by comparing response body sizes (rather than relying only on HTTP status codes).

> ⚠️ **Only use this tool against targets for which you have explicit authorization to test.**

## Features

* Automatically tests a wide range of headers that may influence access control (e.g., `X-Forwarded-For`, `X-Original-URL`, `X-Role`, `Authorization`).
* Compares response content sizes against a baseline to detect behavior changes (pages, content, or authorization differences).
* Generates encoded and path-based header variants (`--encode`).
* Async parallel requests with configurable concurrency (`asyncio` + `aiohttp`).
* Optional root comparison (`--compare-root`) to compare against `scheme://host/`.
* Outputs reproducible `curl` commands for any interesting findings.

## Requirements

* Python 3.8+.
* `aiohttp` package.

Install dependencies:

```bash
python3 -m pip install aiohttp
```

## Usage

Make the script executable and run it:

```bash
chmod +x auth-bypass.py
./auth-bypass.py https://example.com/admin --path /admin --encode --concurrency 10 --compare-root
```

### Main Arguments

* `url` (required): Target URL (e.g. `https://example.com/admin?x=1`).
* `--path /PATH`: Force a specific path (overrides path parsed from the URL).
* `--encode`: Generate URL-encoded variants for header values and payloads.
* `--concurrency N`: Maximum concurrent requests (default: `5`).
* `--compare-root`: Also fetch and compare a baseline for the root (`scheme://host/`).
* `--no-dup`: Deduplicate results by keeping only unique `(status, size-diff)` pairs (enabled by default).

## Example

```bash
./auth-bypass.py https://example.com/admin --encode --concurrency 20 --compare-root
```

Example output (excerpt):

```
🔍 Testing headers on: https://example.com/admin
📥 Parsed: host=example.com, path=/admin, path_noslash=admin, query=, encoded_path=%2Fadmin
📝 Building variants...

----------------------------------------
🚀 Starting GET tests...
📏 Baseline (target) : Status=403, Size=1234 bytes
📏 Baseline (root)   : Status=200, Size=2000 bytes

🔴 [GET   ] X-Forwarded-For: 127.0.0.1                 Status=200 Size=+766 [Potential 403 Bypass]  req-> https://example.com/admin (compared -> full baseline: 403/1234B)
   ➤ curl -k -X GET -H "X-Forwarded-For: 127.0.0.1" "https://example.com/admin"

🟡 [POST  ] X-Role: admin                             Status=200 Size=+50 [Content Changed]  req-> https://example.com/ (compared -> root baseline: 200/2000B)
   ➤ curl -k -X POST -H "X-Role: admin" -d 'role=admin' "https://example.com/"
```

Legend:

* `🔴 [Potential 403 Bypass]` — status changed (e.g., `403` → `200`) indicating a potential bypass.
* `🟡 [Content Changed]` — content size changed more than the configured threshold.
* `🟢` — no meaningful change.

## How it works (brief)

1. Fetch baseline response for the target URL (and optionally the root).
2. Build header and payload variants from templates, including path and encoded variants.
3. Send requests concurrently and compare HTTP status and response size to the baseline.
4. Flag any results where status differs or content size difference exceeds `SIZE_DIFF_THRESHOLD`.
5. Print findings along with reproducible `curl` commands.

## Configurable constants in the script

* `METHODS`: list of HTTP methods to test (default: `["GET","POST","PUT","DELETE","PATCH"]`).
* `TIMEOUT`: request timeout in seconds (default: `10`).
* `SIZE_DIFF_THRESHOLD`: number of bytes difference considered significant (default: `20`).

## SSL behavior

The script creates an SSL context that **disables certificate verification** (`CERT_NONE`) to allow testing hosts with self-signed certificates. Change this in the script if you want to enforce SSL verification.

## Legal & Safety Recommendations

* Do **not** scan or test targets without explicit written permission.
* Keep authorization records for any penetration test.
* Follow local laws and the target’s acceptable use policy.

## Suggestions for improvements

* Add CLI options to export results to `json` or `csv`.
* Add authentication support for targets requiring Basic/Bearer credentials (CLI flags).
* Add more header/payload templates and fine-tune encoding strategies.
* Add logging and rate-limiting controls.

## Contributing

Contributions welcome: fork the repository and submit pull requests for bug fixes, additional headers, output formats, or other enhancements.
