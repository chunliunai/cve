# cve

| Product | Report |
|---|---|
| siam-server | [xxe](siam-server/xxe.md) |
| StaffDeck | [probe RCE](staffdeck/probe-rce.md) · [probe SSRF + env secret](staffdeck/probe-ssrf-secret.md) |
| DataAgent | [JDBC URL injection](dataagent/jdbc-url-injection.md) |
| AI Chatbot Framework | [base_url redirect SSRF](ai-chatbot-framework/ssrf-base-url.md) · [scan bypass (persistent prompt injection)](ai-chatbot-framework/scan-bypass.md) |
| RAGFlow | [shared strict SSRF client DNS rebinding bypass](ragflow/dns-rebinding-ssrf.md) · [ScoredSwitch base_url validation bypass leads to server-side SSRF](ragflow/scored-switch-base-url-ssrf.md) |
| Agent Zero | [Socket.IO /ws pre-auth import RCE](agent-zero/ws-rce.md) · [memory dashboard pickle RCE](agent-zero/memory-pickle-rce.md) · [tool_name path traversal RCE](agent-zero/toolname-path-traversal-rce.md) · [image_get symlink bypass (file read + XSS)](agent-zero/image-get-symlink-bypass.md) · [notification center stored XSS](agent-zero/notification-stored-xss.md) · [document_query DNS rebinding SSRF](agent-zero/document-query-dns-rebinding.md) |
| cc-haha | [desktop workspace trust boundary missing](cc-haha/workspace-trust-boundary.md) |
| Cline | [third-party Provider OAuth callbacks missing state validation](cline/provider-oauth-callback-missing-state.md) |
| Trae Agent | [workspace config auto-loading causes MCP stdio host command execution](trae-agent/workspace-config-mcp-rce.md) · [Docker tool-name normalization mismatch leads to host escape RCE](trae-agent/docker-tool-name-normalization-escape-rce.md) · [Docker mode `.git/config` `diff.external` injection leads to host command execution](trae-agent/docker-git-external-diff-host-escape.md) |
| BrowserUse WebUI | [hidden MCP config leads to unauthenticated command execution](browser-use-webui/mcp-config-rce.md) · [Deep Research arbitrary file read/write](browser-use-webui/deep-research-file-rw.md) |
| Goose | [project plugin auto-enable leads to host command execution in untrusted repositories](goose/project-plugin-auto-enable-rce.md) · [Summon auto-discovers project recipe and executes host commands via delegate](goose/summon-recipe-delegate-rce.md) |
| OpenHarness | [indirect prompt injection via project skill symlink and attacker-controlled web_search endpoint leads to sensitive file exfiltration](openharness/project-skill-symlink-websearch-exfil.md) · [DNS rebinding TOCTOU SSRF in web_fetch / web_search](openharness/dns-rebinding-web-fetch-web-search-ssrf.md) |
| Engram | [Obsidian topic hub path traversal on Windows leads to arbitrary Markdown overwrite and persistent prompt injection](engram/obsidian-topic-hub-path-traversal.md) |
| Flue | [dev server `flue-markdown:` virtual module arbitrary file read](flue/vite-flue-markdown-arbitrary-file-read.md) |
| Omnigent | [uploaded Agent Bundle uses `os_env.sandbox.env_passthrough` to read Runner host environment variables](omnigent/uploaded-bundle-env-passthrough-runner-env.md) |
