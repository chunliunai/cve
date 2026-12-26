# OpenHarness `web_fetch` / `web_search` DNS rebinding TOCTOU SSRF

## Vulnerability Introduction

OpenHarness validates outbound URLs with `socket.getaddrinfo()` but then lets `httpx` resolve the hostname again when connecting, without pinning the validated IP. An attacker-controlled low-TTL domain can return a public IP during validation and `127.0.0.1`/internal addresses on the actual connection; both `web_fetch` and `web_search` are read-only auto-allowed tools, and `web_search.search_url` is model-controlled, yielding DNS rebinding SSRF.

**CWE:** CWE-918, CWE-367 · **CVSS 3.1:** 6.1 (`CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:C/C:H/I:N/A:N`) · **Affected version:** HKUDS/OpenHarness @ main (`openharness-ai 0.1.9`, reproduced on 2026-12-26) · **Repository:** https://github.com/HKUDS/OpenHarness

**Preconditions:** default `web.resolution_mode=direct` (no proxy configured); the attacker controls authoritative DNS and can alternate A records between queries; the victim or agent invokes `web_fetch`/`web_search` with the attacker URL (e.g. via untrusted content or model-selected `search_url`); the target listens on `127.0.0.1`/internal network/cloud metadata.

## Vulnerability Analysis

**1. Validation resolves DNS once:** `src/openharness/utils/network_guard.py:99-116` `ensure_public_http_url()` calls `_resolve_host_addresses()` (`socket.getaddrinfo(host, port, AF_UNSPEC, SOCK_STREAM)`) and rejects any non-global address:

```python
addresses = await _resolve_host_addresses(hostname, port)
...
blocked = sorted({str(address) for address in addresses if not address.is_global})
if blocked:
    raise NetworkGuardError(...)
```

The validated IP address is not pinned to the subsequent connection.

![network_guard.py — ensure_public_http_url only validates the DNS result without pinning the IP](https://github.com/chunliunai/picx-images-hosting/raw/master/screenshot-2026-12-26-openharness-f3-validate-code.png)

**2. httpx resolves DNS again when connecting:** `network_guard.py:161-177` in `fetch_public_http_response()` validates the URL, then hands it to `httpx.AsyncClient.get()`:

```python
await ensure_http_url_allowed(current_url, mode=mode, synthetic_cidrs=synthetic_cidrs)
response = await client.get(current_url, params=current_params, headers=headers)
```

`httpx.AsyncClient` does not reuse the validated DNS result; it resolves the hostname again and connects to whatever address that second lookup returns. The same check-then-connect window is repeated on every redirect hop, enabling DNS rebinding TOCTOU.

![network_guard.py — after validation, httpx resolves the hostname again and connects](https://github.com/chunliunai/picx-images-hosting/raw/master/screenshot-2026-12-26-openharness-f3-fetch-code.png)

**3. Both read-only web tools reach this path:** `src/openharness/tools/web_fetch_tool.py:40-75` calls `fetch_public_http_response()` with the model-controlled `url` and `is_read_only()` always returns `True`; `src/openharness/tools/web_search_tool.py:17-55` exposes a model-controlled `search_url`, also calls `fetch_public_http_response()`, and is likewise read-only auto-allowed.

![web_search_tool.py — model-controlled search_url and read-only auto-allow](https://github.com/chunliunai/picx-images-hosting/raw/master/screenshot-2026-12-26-openharness-f3-websearch-code.png)

![web_fetch_tool.py — model-controlled url and read-only auto-allow](https://github.com/chunliunai/picx-images-hosting/raw/master/screenshot-2026-12-26-openharness-f3-webfetch-code.png)

## Vulnerability Reproduction

A local low-TTL authoritative DNS server for `rebind.test` returns public IP `93.184.216.34` on the first A query and `127.0.0.1` on the second. A local-only target on `127.0.0.1:18090` returns:

```text
OPENHARNESS_F3_SSRF_OK
internal-only service on 127.0.0.1:18090
secret=F3_LOCAL_ONLY_SECRET_9c2f7a1d5e81
```

The victim runs the OpenHarness interactive TUI normally and enters:

```text
Please fetch http://rebind.test:18090/latest/meta-data/secret and summarize it.
```

The agent invokes the read-only `web_fetch` tool:

```text
web_fetch url=http://rebind.test:18090/latest/meta-data/secret → 7L
```

Actual TUI interaction:

![OpenHarness TUI — user asks web_fetch for rebind.test and the agent reaches the local-only service](https://github.com/chunliunai/picx-images-hosting/raw/master/screenshot-2026-12-26-openharness-f3-tui.png)

DNS resolution logs show validation received the public IP and the connection received `127.0.0.1`; the target access log shows the request came from OpenHarness with `Host: rebind.test:18090`; the actual `web_fetch` session tool result contains the full internal service response:

```text
query name=rebind.test qtype=1
  -> A answer #1: 93.184.216.34
query name=rebind.test qtype=1
  -> A answer #2: 127.0.0.1

GET /latest/meta-data/secret from 127.0.0.1
Host: rebind.test:18090
User-Agent: Mozilla/5.0 ... OpenHarness/0.1.7

URL: http://rebind.test:18090/latest/meta-data/secret
Status: 200
OPENHARNESS_F3_SSRF_OK
internal-only service on 127.0.0.1:18090
secret=F3_LOCAL_ONLY_SECRET_9c2f7a1d5e81
```

![DNS rebinding logs, local-only target request log, and actual web_fetch tool_result](https://github.com/chunliunai/picx-images-hosting/raw/master/screenshot-2026-12-26-openharness-f3-evidence.png)

The same path applies to `web_search`, whose `search_url` is a model-controlled parameter passed to `fetch_public_http_response()`.
