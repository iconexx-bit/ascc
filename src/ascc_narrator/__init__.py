"""ASCC narrator (CLAUDE.md, "AI layer (A3-AI)", AI-9).

Loaded by core by name on `ASCC_LLM=on`; core never imports it. Asks one model
through an OpenAI-compatible endpoint (the LiteLLM proxy) for a short text per
result and returns a mapping from fingerprint to text. Core treats that mapping
as attacker-controlled: it filters it (AI-5) and writes message.markdown only.

Configuration (environment):
  ASCC_LLM_BASE_URL  http(s) URL of the proxy, e.g. http://127.0.0.1:4000
  ASCC_LLM_MODEL     model name as the proxy knows it
  ASCC_LLM_API_KEY   optional bearer key; sent only to ASCC_LLM_BASE_URL
  ASCC_LLM_TIMEOUT   seconds, 1-600, default 60

Any failure raises; core then keeps every deterministic message.text.
"""

from __future__ import annotations

import json
import os
import re
import sys
from typing import Any

import httpx  # the `narrator` extra; without it this import fails and ASCC_LLM=on exits 2

from ascc_narrator.prompt import messages

MAX_RESPONSE_BYTES = 1_000_000
_TIMEOUT = re.compile(r"^[1-9][0-9]{0,2}$")
_COST = re.compile(r"^[0-9]+(\.[0-9]+)?([eE]-?[0-9]+)?$")


class NarratorError(RuntimeError):
    """Configuration, transport or response failure. Never carries the key."""


def _config() -> tuple[str, str, str | None, float]:
    base = os.environ.get("ASCC_LLM_BASE_URL", "")
    model = os.environ.get("ASCC_LLM_MODEL", "")
    key = os.environ.get("ASCC_LLM_API_KEY") or None
    raw_timeout = os.environ.get("ASCC_LLM_TIMEOUT", "60")
    if not re.match(r"^https?://[^\s/?#]+(/[^\s?#]*)?$", base):
        raise NarratorError("ASCC_LLM_BASE_URL must be an http(s) URL")
    if not model or len(model) > 200 or any(c.isspace() for c in model):
        raise NarratorError("ASCC_LLM_MODEL must be set (no spaces, at most 200 characters)")
    if not _TIMEOUT.match(raw_timeout) or not 1 <= int(raw_timeout) <= 600:
        raise NarratorError("ASCC_LLM_TIMEOUT must be whole seconds, 1-600")
    return base.rstrip("/"), model, key, float(raw_timeout)


def _json_object(content: str) -> dict[str, Any]:
    start, end = content.find("{"), content.rfind("}")
    if start < 0 or end < start:
        raise NarratorError("model answer holds no JSON object")
    try:
        value = json.loads(content[start : end + 1])
    except ValueError:
        raise NarratorError("model answer is not valid JSON") from None
    if not isinstance(value, dict):
        raise NarratorError("model answer is not a JSON object")
    return value


def narrate(
    results: list[dict[str, Any]], *, transport: httpx.BaseTransport | None = None
) -> dict[str, Any]:
    base, model, key, timeout = _config()
    headers = {"Content-Type": "application/json"}
    if key is not None:
        headers["Authorization"] = f"Bearer {key}"
    body = {"model": model, "messages": messages(results), "temperature": 0}
    # trust_env=False: no proxy or netrc from the environment, so the key goes
    # nowhere but base; redirects are never followed (httpx default, made explicit).
    with httpx.Client(
        timeout=timeout, trust_env=False, follow_redirects=False, transport=transport
    ) as client:
        try:
            with client.stream(
                "POST", f"{base}/v1/chat/completions", json=body, headers=headers
            ) as response:
                if response.status_code != 200:
                    raise NarratorError(f"proxy answered HTTP {response.status_code}")
                # LiteLLM names the provider model it routed to and the cost of the call
                # in headers; the body's "model" may echo the alias.
                routed = response.headers.get("x-litellm-model-name")
                cost = response.headers.get("x-litellm-response-cost", "")
                raw = b""
                for chunk in response.iter_bytes():
                    raw += chunk
                    if len(raw) > MAX_RESPONSE_BYTES:
                        raise NarratorError("proxy answer larger than 1 MB")
        except httpx.HTTPError as exc:
            raise NarratorError(f"transport: {type(exc).__name__}") from None
    try:
        reply = json.loads(raw)
        content = reply["choices"][0]["message"]["content"]
        resolved = routed or reply.get("model")
        usage = reply.get("usage") or {}
        prompt_tokens = int(usage.get("prompt_tokens", -1))
        completion_tokens = int(usage.get("completion_tokens", -1))
    except (ValueError, KeyError, IndexError, TypeError, AttributeError):
        raise NarratorError("proxy answer is not a chat completion") from None
    if not isinstance(content, str):
        raise NarratorError("model content is not text")
    cost_usd = cost if _COST.match(cost) else "unknown"
    # AI-6: the provider model id the proxy routed to, tokens and cost; stderr
    # only, one line, inert repr for anything the proxy controls.
    print(
        f"ascc_narrator: model={str(resolved)[:100]!r} prompt_tokens={prompt_tokens} "
        f"completion_tokens={completion_tokens} cost_usd={cost_usd}",
        file=sys.stderr,
    )
    return _json_object(content)
