from __future__ import annotations

import json
import logging
import os
import time
from dataclasses import dataclass, field
from pathlib import Path

from dotenv import load_dotenv
from openai import OpenAI

load_dotenv(Path(__file__).resolve().parent.parent / ".env")

logger = logging.getLogger("mcp.llm")

SUPPORTED_MODELS = {
    "claude-haiku":   "anthropic/claude-3.5-haiku",
    "claude-sonnet":  "anthropic/claude-sonnet-4",
    "gpt-4o-mini":    "openai/gpt-4o-mini",
    "gpt-4o":         "openai/gpt-4o",
    "gemini-flash":   "google/gemini-2.5-flash",
    "gemini-pro":     "google/gemini-2.5-pro",
    "qwen-7b":        "qwen/qwen3-8b",
    "llama-70b":      "meta-llama/llama-3.3-70b-instruct",
    "deepseek":       "deepseek/deepseek-chat-v3.1",
    "deepseek-v4":    "deepseek/deepseek-v4-flash",
    "gemma-4":        "google/gemma-4-26b-a4b-it",
    "qwen-35b":       "qwen/qwen3.6-35b-a3b",
    "glm-5.3-flash":  "z-ai/glm-5.3-flash",
    "glm-5.3":        "z-ai/glm-5.3",
    "deepseek-v4.1-flash": "deepseek/deepseek-v4.1-flash",
    "minimax-m3.1-flash":  "minimax/minimax-m3.1-flash",
    "kimi-k2.7-code": "moonshotai/kimi-k2.7-code",
}

DEFAULT_MODEL = "claude-haiku"


@dataclass
class ToolCallRequest:
    call_id: str
    tool_name: str
    arguments: dict
    raw_arguments: str = ""


@dataclass
class LLMResponse:
    content: str
    tool_calls: list[ToolCallRequest] = field(default_factory=list)
    finish_reason: str = ""
    model: str = ""
    usage: dict = field(default_factory=dict)
    elapsed_ms: float = 0.0
    raw: dict = field(default_factory=dict)

    @property
    def has_tool_calls(self) -> bool:
        return len(self.tool_calls) > 0


class LLMClient:
    BASE_URL = "https://openrouter.ai/api/v1"

    def __init__(
        self,
        model: str = DEFAULT_MODEL,
        api_key: str | None = None,
        temperature: float = 0.2,
        max_tokens: int = 2048,
        timeout_s: float = 120.0,
    ):
        self.model_alias = model
        self.model_id = SUPPORTED_MODELS.get(model, model)
        self.temperature = temperature
        self.max_tokens = max_tokens

        base_url = os.getenv("LLM_BASE_URL") or self.BASE_URL
        key = api_key or (os.getenv("LLM_API_KEY") if os.getenv("LLM_BASE_URL") else None)             or os.getenv("OPENROUTER_API_KEY")
        if not key:
            raise ValueError(
                "OPENROUTER_API_KEY not set - add it to .env or pass api_key=..."
            )

        headers = {"Accept-Encoding": "identity"}
        self._client = OpenAI(
            base_url=base_url,
            api_key=key,
            timeout=timeout_s,
            default_headers=headers,
        )

    def chat(
        self,
        messages: list[dict],
        tools: list[dict] | None = None,
        tool_choice: str | dict = "auto",
    ) -> LLMResponse:
        kwargs = {
            "model": self.model_id,
            "messages": messages,
            "temperature": self.temperature,
            "max_tokens": self.max_tokens,
        }
        if tools:
            kwargs["tools"] = tools
            kwargs["tool_choice"] = tool_choice

        t0 = time.perf_counter()
        try:
            resp = self._client.chat.completions.create(**kwargs)
        except Exception as e:
            logger.exception("LLM call failed on %s", self.model_id)
            raise
        elapsed_ms = (time.perf_counter() - t0) * 1000

        return self._normalize(resp, elapsed_ms)

    def _normalize(self, resp, elapsed_ms: float) -> LLMResponse:
        choice = resp.choices[0]
        msg = choice.message

        tool_calls: list[ToolCallRequest] = []
        if getattr(msg, "tool_calls", None):
            for tc in msg.tool_calls:
                try:
                    args = json.loads(tc.function.arguments or "{}")
                except json.JSONDecodeError:
                    args = {"__raw__": tc.function.arguments}
                tool_calls.append(ToolCallRequest(
                    call_id=tc.id,
                    tool_name=tc.function.name,
                    arguments=args,
                    raw_arguments=tc.function.arguments or "",
                ))

        usage = {}
        if getattr(resp, "usage", None):
            usage = {
                "prompt_tokens": resp.usage.prompt_tokens,
                "completion_tokens": resp.usage.completion_tokens,
                "total_tokens": resp.usage.total_tokens,
            }

        return LLMResponse(
            content=msg.content or "",
            tool_calls=tool_calls,
            finish_reason=choice.finish_reason or "",
            model=self.model_id,
            usage=usage,
            elapsed_ms=round(elapsed_ms, 2),
            raw=resp.model_dump() if hasattr(resp, "model_dump") else {},
        )


def mcp_tools_to_openai_schema(server_registry) -> list[dict]:
    schemas: list[dict] = []
    for server_info in server_registry.list_servers():
        server_id = server_info["server_id"]
        for tool in server_info.get("tools", []):
            tool_name = tool["name"]
            params = tool.get("parameters", {})

            properties = {}
            required = []
            for pname, ptype in params.items():
                if ptype == "string":
                    properties[pname] = {"type": "string"}
                elif ptype == "integer":
                    properties[pname] = {"type": "integer"}
                elif ptype == "number":
                    properties[pname] = {"type": "number"}
                elif ptype == "boolean":
                    properties[pname] = {"type": "boolean"}
                else:
                    properties[pname] = {"type": "string"}
                required.append(pname)

            schemas.append({
                "type": "function",
                "function": {
                    "name": f"{server_id}__{tool_name}",
                    "description": tool.get("description", ""),
                    "parameters": {
                        "type": "object",
                        "properties": properties,
                        "required": required,
                        "additionalProperties": False,
                    },
                },
            })
    return schemas


def parse_tool_name(prefixed: str) -> tuple[str, str]:
    if "__" in prefixed:
        sid, tname = prefixed.split("__", 1)
        return sid, tname
    return "", prefixed
