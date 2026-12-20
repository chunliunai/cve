# RAGFlow shared strict SSRF client DNS rebinding bypass (F2)

## Vulnerability Introduction

RAGFlow's model provider requests all use the strict SSRF client returned by `GetSSRFHTTPClient()`: `strictSSRFTransport.RoundTrip()` first calls `AssertURLSafe()` to resolve the hostname and validate the public IP, then passes the request to the default `http.Transport`, which resolves the hostname again to connect; validation and connection are not pinned to the same IP. An attacker-controlled TTL=0 domain can return a public IP on the first lookup and switch to an internal private IP (e.g. `127.0.0.1`) on the second, bypassing the SSRF protection and reaching internal/cloud metadata services (DNS rebinding TOCTOU).

**CWE:** CWE-918, CWE-367 · **CVSS 3.1:** 6.3 (`CVSS:3.1/AV:N/AC:H/PR:L/UI:N/S:C/C:H/I:N/A:N`, authenticated tenant user) · **Affected version:** infiniflow/ragflow @ main (snapshot 2026-12-20) · **Repository:** https://github.com/infiniflow/ragflow

**Preconditions:** an authenticated tenant user can configure a model provider's `base_url`; the attacker controls a TTL=0 domain that can switch between a public and an internal IP between the two resolutions; an internal/cloud metadata target exists; the result is reflected via model calls / connection tests.

## vulnerability analysis

**1. Shared strict SSRF client:** `internal/common/http.go:103-124` `GetSSRFHTTPClient()` returns `newSSRFHTTPClient()` (`sync.OnceValue`); the client is shared by 55 model drivers (e.g. `internal/entity/models/anthropic.go:44-46` and `openai.go:51-53` set `httpClient: common.GetSSRFHTTPClient()`), and the provider `base_url` is configurable by the tenant user.

![internal/common/http.go 90-124 — GetSSRFHTTPClient / newSSRFHTTPClient](https://github.com/chunliunai/picx-images-hosting/raw/master/screenshot-2026-12-20-ragflow-f2-client.png)

![internal/entity/models/anthropic.go 41-49 — AnthropicModel uses common.GetSSRFHTTPClient()](https://github.com/chunliunai/picx-images-hosting/raw/master/screenshot-2026-12-20-ragflow-f2-provider.png)

**2. Validation and connection are not pinned to the same IP:** `internal/common/http.go:418-430` `strictSSRFTransport.RoundTrip()` first calls `AssertURLSafe(req.URL.String())` for one DNS resolution and validation (`LookupHost` → requires a public IP), then directly `return t.base.RoundTrip(req)`; `base` is a `Clone()` of `http.DefaultTransport` (`internal/common/http.go:107-124`), which resolves the hostname again when establishing the connection, without pinning the validated IP.

![internal/common/http.go 418-430 — strictSSRFTransport.RoundTrip: AssertURLSafe then t.base.RoundTrip](https://github.com/chunliunai/picx-images-hosting/raw/master/screenshot-2026-12-20-ragflow-f2-roundtrip.png)

**3. Comparison within the project:** paths such as `connectorRequest` and file upload/download pin the IP after validation; `strictSSRFTransport` does not, which is a gap in the shared client (all model providers using this client are affected).

## Vulnerability reproduction

### data packet (local RAGFlow internal/common code; direct private URL blocked, DNS rebinding hits internal)

```text
Target: local F2 harness using actual ragflow/internal/common
Code: internal/common/http.go -> GetSSRFHTTPClient() -> strictSSRFTransport.RoundTrip()
Control: AssertURLSafe("http://127.0.0.1:18081/secret")
Rebinding URL: POST http://f21797745357.rebind.test:18081/secret
Local DNS: 127.0.0.1:53 (WLAN DNS temporarily 127.0.0.1; other domains forwarded)
Rule: *.rebind.test   A query #1 -> 93.184.216.34 (public)
                      A query #2+ -> 127.0.0.1 (internal)
Internal target: 127.0.0.1:18081 -> text/plain RAGFLOW_F2_INTERNAL_SECRET_OK
```

```text
[A] AssertURLSafe(http://127.0.0.1:18081/secret)
    -> URL resolves to a non-public address (127.0.0.1), which is not allowed

[Local DNS log]
13:42:37 A f21797745357.rebind.test #1 -> 93.184.216.34 from 127.0.0.1
13:42:37 A f21797745357.rebind.test #2 -> 127.0.0.1 from 127.0.0.1

[B] GetSSRFHTTPClient() POST http://f21797745357.rebind.test:18081/secret
    status=200 content_type=text/plain body=RAGFLOW_F2_INTERNAL_SECRET_OK
```

![RAGFlow F2 DNS rebinding — direct 127.0.0.1 blocked by AssertURLSafe; DNS #1 93.184.216.34 -> #2 127.0.0.1; GetSSRFHTTPClient POST returned internal secret](https://github.com/chunliunai/picx-images-hosting/raw/master/screenshot-2026-12-20-ragflow-f2-rebind.png)

The reproduction uses the unmodified `internal/common` package (a Go harness calls `GetSSRFHTTPClient()` directly). A direct request to the internal URL is blocked by `AssertURLSafe`; after the rebinding domain's second resolution returns `127.0.0.1`, the shared SSRF client actually connects to the internal service at `127.0.0.1:18081` and retrieves `RAGFLOW_F2_INTERNAL_SECRET_OK`.
