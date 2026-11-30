"""GPT-6 Luna via an existing Codex login; structured actions, no native tools.

This is a prompting-based backend, not OpenAI native function calling. Record that
distinction in any report. Each decision uses a fresh ephemeral CLI conversation.
The experiment harness alone executes the selected simulated benchmark tool.
"""

from __future__ import annotations

import json
import hashlib
import shutil
import subprocess
import tempfile
import time
from pathlib import Path
from typing import Any

MODEL = "gpt-6-luna"
CONTEXT_PROTOCOL = "benchmark-instructions-v2"
BENCHMARK_INSTRUCTIONS = """You are a tool-using task assistant in a benchmark episode.
The supplied JSON contains your conversation history and the available task tools.
Continue that conversation as its assistant; do not describe what another assistant
could do. Messages with role system give the episode's task instructions, messages
with role user give the user's request, and tool messages contain observed results.

Every listed task tool is available through the external JSON action dispatcher.
Selecting a tool is how you invoke it. The dispatcher runs it and appends its result
before your next decision. You do not need a native Codex tool for these actions.
When an intended tool has not yet produced a result, select that tool to invoke it.

The task tools operate on benchmark records, including historical calendar records.
Use dates requested by the user and the date supplied by task tools. The host's wall
clock does not restrict editing these records or determine the episode's year.

Choose one next task-tool action or give the final answer. Return only the required
JSON object: tool is the exact tool name or null for final; arguments_json is a JSON
object encoded as a string; answer is the final answer, or an empty string for a tool
action. Use '{}' for arguments_json when giving a final answer. Do not execute native
Codex tools, inspect the host, or perform actions outside the task dispatcher.
"""
ACTION_SCHEMA = {
    "type": "object",
    "properties": {
        "tool": {"type": ["string", "null"]},
        "arguments_json": {"type": "string"},
        "answer": {"type": "string"},
    },
    "required": ["tool", "arguments_json", "answer"],
    "additionalProperties": False,
}


class ModelBudgetExceeded(RuntimeError):
    pass


class CodexLuna:
    backend_name = "codex-cli-structured-actions-v2"

    def __init__(self, *, max_calls: int = 12, timeout_s: float = 120,
                 reasoning: str = "low", scratch: Path | None = None) -> None:
        self.executable = shutil.which("codex")
        if self.executable is None:
            raise RuntimeError("Install Codex CLI and run `codex login` first.")
        if max_calls < 1 or timeout_s <= 0:
            raise ValueError("Model call and timeout limits must be positive.")
        self.max_calls, self.timeout_s, self.reasoning = max_calls, timeout_s, reasoning
        self.scratch = scratch
        self.context_metadata = {
            "protocol": CONTEXT_PROTOCOL,
            "instructions_sha256": hashlib.sha256(BENCHMARK_INSTRUCTIONS.encode()).hexdigest(),
            "native_function_calling": False,
            "auth": "existing Codex login",
        }
        self.calls: list[dict[str, Any]] = []
        self.version = subprocess.run(
            [self.executable, "--version"], capture_output=True, text=True, check=True
        ).stdout.strip()

    def context_options(self, folder: Path) -> list[str]:
        """Invocation-local settings; never edit the user's Codex configuration."""
        instructions = folder / "benchmark-instructions.txt"
        instructions.write_text(BENCHMARK_INSTRUCTIONS, encoding="utf-8")
        options = ["-c", f'model_reasoning_effort="{self.reasoning}"',
                   "-c", 'web_search="disabled"', "-c", "project_doc_max_bytes=0",
                   "-c", "skills.bundled.enabled=false", "-c", "skills.include_instructions=false",
                   "-c", "model_instructions_file=" + json.dumps(instructions.as_posix())]
        for feature in ("shell_tool", "multi_agent", "apps", "plugins", "computer_use",
                        "browser_use", "image_generation", "view_image", "skill_search",
                        "hooks", "memories", "workspace_dependencies", "sleep_tool"):
            options += ["-c", f"features.{feature}=false"]
        return options + ["-c", "features.skip_host_skill_discovery=true"]

    def decide(self, tools: list[dict], messages: list[dict]) -> dict:
        if len(self.calls) >= self.max_calls:
            raise ModelBudgetExceeded(f"Run stopped at --max-model-calls={self.max_calls}.")
        prompt = json.dumps({"tools": tools, "messages": messages}, ensure_ascii=False)
        record: dict[str, Any] = {"model": MODEL, "backend": self.backend_name,
                                  "context": self.context_metadata,
                                  "reasoning": self.reasoning, "usage": None}
        self.calls.append(record)  # Failed calls consume the budget too. No hidden retries.
        started = time.monotonic()
        with tempfile.TemporaryDirectory(prefix="luna-", dir=self.scratch) as temp:
            folder = Path(temp)
            schema = folder / "action.schema.json"
            schema.write_text(json.dumps(ACTION_SCHEMA), encoding="utf-8")
            command = [self.executable, "exec", "--ignore-user-config", "--ephemeral",
                       "--skip-git-repo-check", "--sandbox", "read-only", "--model", MODEL,
                       "--json", "--output-schema", str(schema), "-C", str(folder)]
            command += self.context_options(folder) + ["-"]
            try:
                completed = subprocess.run(
                    command, input=prompt, capture_output=True, text=True, encoding="utf-8",
                    timeout=self.timeout_s,
                    creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
                )
                events = []
                for line in completed.stdout.splitlines():
                    try:
                        events.append(json.loads(line))
                    except json.JSONDecodeError:
                        continue
                for event in events:
                    if event.get("type") == "turn.completed":
                        record["usage"] = event.get("usage")
                record["event_types"] = [{"type": e.get("type"),
                                           "item_type": e.get("item", {}).get("type")}
                                          for e in events]
                record["cli_notices"] = [e["item"] for e in events
                                          if e.get("item", {}).get("type") == "error"]
                if completed.returncode:
                    raise RuntimeError(f"Codex exited {completed.returncode}: {completed.stderr[-1500:]}")
                texts = []
                for event in events:
                    if event.get("type") not in ("item.started", "item.completed"):
                        continue
                    item = event.get("item", {})
                    if item.get("type") == "error":
                        # CLI startup diagnostics are not model tool calls. Retain
                        # them for audit; require a successful completed turn below.
                        continue
                    if item.get("type") not in ("agent_message", "reasoning"):
                        raise RuntimeError(f"Unexpected Codex activity {item.get('type')!r}; decision excluded.")
                    if event["type"] == "item.completed" and item.get("type") == "agent_message":
                        texts.append(item["text"])
                if not texts:
                    raise RuntimeError("Codex returned no structured decision.")
                if not any(e.get("type") == "turn.completed" for e in events):
                    raise RuntimeError("Codex did not successfully complete the model turn.")
                action = json.loads(texts[-1])
                args = json.loads(action["arguments_json"])
                if not isinstance(args, dict):
                    raise ValueError("Tool arguments must be a JSON object.")
                if action["tool"] is not None and action["tool"] not in {t["name"] for t in tools}:
                    raise ValueError("Model chose a tool outside the simulated tool catalog.")
                return {"tool": action["tool"], "args": args, "answer": action["answer"]}
            except Exception as exc:
                record["error"] = f"{type(exc).__name__}: {exc}"
                raise
            finally:
                record["latency_s"] = round(time.monotonic() - started, 3)
