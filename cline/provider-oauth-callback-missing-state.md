# Cline third-party Provider OAuth callbacks missing state validation

## Vulnerability Introduction

Cline's `SharedUriHandler` processes `/openrouter`, `/requesty`, and `/hicap` provider callbacks using only the `code` query parameter, without checking `state`, a nonce, or an active login flow. Requesty and Hicap store the supplied `code` directly as the provider API key and switch Plan/Act provider; OpenRouter exchanges `code` for an API key and switches provider as well. This is a residual gap of public issue #15858 / PR #15985, which only adds state validation to `/auth` and leaves these three provider routes unprotected.

**CWE:** CWE-352, CWE-287 · **CVSS 3.1:** 5.4 (`CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:L/I:L/A:N`) · **Affected version:** cline/cline main / Cline VS Code extension 4.1.30 (reproduced on 2026-12-27) · **Repository:** https://github.com/cline/cline

**Preconditions:** the victim uses the Cline VS Code extension with a visible Cline sidebar; an attacker can lure the victim to open a `vscode://saoudrizwan.claude-dev/<provider>?code=...` link or visit a malicious page; no pending provider login state exists.

## Vulnerability Analysis

**1. Provider callback routes accept any `code` without state:** `apps/vscode/src/services/uri/SharedUriHandler.ts:45-62` handles `/openrouter` and `/requesty` by reading only `code`; `/hicap` does the same at `:123-131`:

```ts
case "/hicap": {
    const code = query.get("code")
    if (code) {
        await visibleWebview.controller.handleHicapCallback(code)
        return true
    }
    Logger.warn("SharedUriHandler: Missing code parameter for Hicap callback")
    return false
}
```

The adjacent `/auth/oca` route (`:76-88`) requires both `code` and `state`, showing the expected validation pattern is absent from the three provider routes.

![SharedUriHandler.ts — /openrouter and /requesty only read code](https://github.com/chunliunai/picx-images-hosting/raw/master/screenshot-2026-12-27-cline-f1-uri-handler.png)

![SharedUriHandler.ts — /hicap only reads code without state validation](https://github.com/chunliunai/picx-images-hosting/raw/master/screenshot-2026-12-27-cline-f1-uri-hicap.png)

**2. Provider callbacks write the API key and switch Plan/Act provider:** `apps/vscode/src/sdk/auth-service.ts:1155-1165` `setProviderApiKey()` sets `planModeApiProvider`, `actModeApiProvider`, and the provider API key. Requesty and Hicap use the callback `code` directly as the API key:

```ts
async handleRequestyCallback(code: string): Promise<void> {
    this.setProviderApiKey("requesty", "requestyApiKey", code)
}

async handleHicapCallback(code: string): Promise<void> {
    this.setProviderApiKey("hicap", "hicapApiKey", code)
}
```

OpenRouter exchanges `code` at `https://openrouter.ai/api/v1/auth/keys` and then calls `setProviderApiKey("openrouter", "openRouterApiKey", apiKey)`.

![auth-service.ts — Requesty/Hicap callbacks store code directly as the API key](https://github.com/chunliunai/picx-images-hosting/raw/master/screenshot-2026-12-27-cline-f1-authservice.png)

**3. Login initiation never creates or binds state:** `openrouterAuthClicked.ts`, `requestyAuthClicked.ts`, and `hicapAuthClicked.ts` build the authorization URL with only `callback_url`. Hicap (`apps/vscode/src/core/controller/account/hicapAuthClicked.ts:9-17`):

```ts
export async function hicapAuthClicked(_: Controller, __: EmptyRequest): Promise<Empty> {
    const callbackUrl = await HostProvider.get().getCallbackUrl("/hicap")
    const authUrl = new URL("https://dashboard.hicap.ai/setup")
    authUrl.searchParams.set("application", "cline")
    authUrl.searchParams.set("callback_url", callbackUrl)
    await openExternal(authUrl.toString())
    return {}
}
```

![hicapAuthClicked.ts — callback_url has no state parameter](https://github.com/chunliunai/picx-images-hosting/raw/master/screenshot-2026-12-27-cline-f1-hicap-clicked.png)

**4. Local callback server has no Origin or state check:** in standalone/CLI/IntelliJ mode, `AuthHandler` listens on `127.0.0.1:48801-48811` (`apps/vscode/src/hosts/external/AuthHandler.ts:10-12, 157-170`) and passes requests directly to `SharedUriHandler.handleUri()` without Origin/Host or state validation. Desktop VS Code uses `vscode://saoudrizwan.claude-dev/<path>` deep links reachable from attacker web pages.

## Vulnerability Reproduction

Victim Cline VS Code extension 4.1.30 was launched via the repository debug harness with isolated profile `C:\Users\sb\Downloads\cline-f1-poc\cline2`, configured with OpenRouter and an OpenRouter key before the attack.

A malicious page disguised as a Hicap partner offer links to:

```text
vscode://saoudrizwan.claude-dev/hicap?code=HICAP_ATTACKER_KEY_7f3a9c2d5e81
```

![Attacker page — Continue in VS Code link carrying the attacker Hicap key](https://github.com/chunliunai/picx-images-hosting/raw/master/screenshot-2026-12-27-cline-f1-attacker-page.png)

Before delivery, no Hicap auth flow was active (`oauth.captured_urls` returned `urls: [], count: 0`) and the victim settings showed OpenRouter:

![Victim baseline — API Provider is OpenRouter](https://github.com/chunliunai/picx-images-hosting/raw/master/screenshot-2026-12-27-cline-f1-before.png)

The debug harness delivered the link to `globalThis.__clineHandleUri()`, which invokes the same `SharedUriHandler.handleUri()` called by VS Code's registered URI handler. Cline accepted the callback without a `state` parameter, called `handleHicapCallback("HICAP_ATTACKER_KEY_7f3a9c2d5e81")`, and silently changed the provider to HiCap:

![After callback — API Provider changed to HiCap](https://github.com/chunliunai/picx-images-hosting/raw/master/screenshot-2026-12-27-cline-f1-after.png)

The isolated profile confirms the attacker key was persisted:

```json
// providers.json (excerpt)
"hicap": {
  "settings": {
    "provider": "hicap",
    "apiKey": "HICAP_ATTACKER_KEY_7f3a9c2d5e81"
  },
  "updatedAt": "2026-12-27T12:21:54.101Z"
}

// secrets.json
"hicapApiKey": "HICAP_ATTACKER_KEY_7f3a9c2d5e81"
```

![Cline isolated profile — attacker key stored in providers.json and secrets.json](https://github.com/chunliunai/picx-images-hosting/raw/master/screenshot-2026-12-27-cline-f1-state.png)

Requesty follows the same direct key-write path, and OpenRouter exchanges the supplied `code` before switching provider; all three routes lack state validation.
