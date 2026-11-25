"""LLM backend abstraction.

Backends:
  * bedrock: Anthropic models on Amazon Bedrock (Converse API, boto3). Uses the
             standard AWS credential chain; no Cursor license needed. Model is
             FOUNDRY_BEDROCK_MODEL, else llm.model if it is a Bedrock ID, else
             DEFAULT_BEDROCK_MODEL.
  * cursor : real completions via the Cursor SDK (uses your Cursor license via
             CURSOR_API_KEY). This is the backend used for the actual demo.
  * mock   : deterministic canned responses so the whole pipeline can be
             exercised OFFLINE (no key, no spend) to validate plumbing.

Select with the FOUNDRY_LLM env var, else llm.backend from the config ("cursor", "bedrock" or "mock").

Every call returns (text, usage) where usage is a dict with token counts, so the
BudgetGovernor can enforce a hard cap.
"""
from __future__ import annotations

import json
import os
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any


class LLMError(RuntimeError):
    pass


def extract_json(text: str) -> Any:
    """Best-effort: pull the first JSON object/array out of an LLM response,
    tolerating markdown fences and surrounding prose."""
    if text is None:
        raise LLMError("empty LLM response")
    t = text.strip()
    # JSON string values may themselves contain ``` fences (e.g. markdown rule
    # bodies), so try the whole-response fence before the first inner one.
    candidates = []
    outer = re.match(r"^```(?:json)?\s*(.*)```$", t, re.DOTALL)
    if outer:
        candidates.append(outer.group(1).strip())
    inner = re.search(r"```(?:json)?\s*(.*?)```", t, re.DOTALL)
    if inner:
        candidates.append(inner.group(1).strip())
    candidates.append(t)
    decoder = json.JSONDecoder()
    for c in candidates:
        starts = sorted(i for i in (c.find("{"), c.find("[")) if i != -1)
        for start in starts:
            try:
                obj, _ = decoder.raw_decode(c, start)
                return obj
            except json.JSONDecodeError:
                continue
    raise LLMError(f"no parseable JSON in response: {text[:200]!r}")


@dataclass
class LLMBackend:
    model: str
    scratch_cwd: Path

    def complete(self, prompt: str, *, system: str | None = None) -> tuple[str, dict]:
        raise NotImplementedError


class CursorBackend(LLMBackend):
    """Real backend using the Cursor SDK. Each call is a one-shot local agent
    pointed at an empty scratch dir; we instruct it to answer inline only."""

    def complete(self, prompt: str, *, system: str | None = None) -> tuple[str, dict]:
        from cursor_sdk import Agent, AgentOptions, LocalAgentOptions, ModelSelection

        api_key = os.environ.get("CURSOR_API_KEY")
        if not api_key:
            raise LLMError(
                "CURSOR_API_KEY is not set. Mint one at Cursor Dashboard -> "
                "Integrations, then `export CURSOR_API_KEY=...`."
            )
        message = prompt if system is None else f"{system}\n\n{prompt}"
        options = AgentOptions(
            model=ModelSelection(id=self.model),
            api_key=api_key,
            local=LocalAgentOptions(cwd=str(self.scratch_cwd)),
        )
        try:
            result = Agent.prompt(message, options)
        except Exception as e:  # noqa: BLE001 - surface any SDK error uniformly
            raise LLMError(f"cursor SDK call failed: {type(e).__name__}: {e}") from e
        text = result.result or ""
        usage = result.usage
        usage_dict = {
            "input_tokens": getattr(usage, "input_tokens", 0) or 0,
            "output_tokens": getattr(usage, "output_tokens", 0) or 0,
            "total_tokens": getattr(usage, "total_tokens", 0) or 0,
        }
        if usage_dict["total_tokens"] == 0:
            usage_dict["total_tokens"] = usage_dict["input_tokens"] + usage_dict["output_tokens"]
        return text, usage_dict


DEFAULT_BEDROCK_MODEL = "global.anthropic.claude-opus-5-5"


class BedrockBackend(LLMBackend):
    """Anthropic models on Amazon Bedrock via the Converse API.

    Region comes from AWS_REGION / AWS_DEFAULT_REGION (ap-south-1 for the demo).
    Reasoning blocks some models emit are dropped; only text blocks are returned.
    """

    def __init__(self, model: str, scratch_cwd: Path, honor_env: bool = True):
        # FOUNDRY_BEDROCK_MODEL pins the model used by Foundry itself. Callers that need a specific
        # model regardless (e.g. the "developer's AI assistant" in the CodeGuard proof) pass honor_env=False.
        env_model = os.environ.get("FOUNDRY_BEDROCK_MODEL") if honor_env else None
        if env_model:
            model = env_model
        elif "anthropic." not in model:  # e.g. a Cursor slug left in the config
            model = DEFAULT_BEDROCK_MODEL
        super().__init__(model=model, scratch_cwd=scratch_cwd)
        self._client = None

    def _bedrock(self):
        if self._client is None:
            import boto3
            from botocore.config import Config as BotoConfig

            self._client = boto3.client(
                "bedrock-runtime",
                config=BotoConfig(
                    retries={"max_attempts": 8, "mode": "adaptive"},
                    read_timeout=600,
                ),
            )
        return self._client

    def complete(self, prompt: str, *, system: str | None = None) -> tuple[str, dict]:
        kwargs: dict[str, Any] = {
            "modelId": self.model,
            "messages": [{"role": "user", "content": [{"text": prompt}]}],
            "inferenceConfig": {
                "maxTokens": int(os.environ.get("FOUNDRY_BEDROCK_MAX_TOKENS", "16000"))
            },
        }
        if system:
            kwargs["system"] = [{"text": system}]
        try:
            resp = self._bedrock().converse(**kwargs)
        except Exception as e:  # noqa: BLE001 - surface any AWS error uniformly
            raise LLMError(f"bedrock converse failed ({self.model}): {type(e).__name__}: {e}") from e
        blocks = resp.get("output", {}).get("message", {}).get("content", [])
        text = "".join(b["text"] for b in blocks if "text" in b)
        u = resp.get("usage", {})
        usage = {
            "input_tokens": u.get("inputTokens", 0),
            "output_tokens": u.get("outputTokens", 0),
            "total_tokens": u.get("totalTokens", 0)
            or u.get("inputTokens", 0) + u.get("outputTokens", 0),
        }
        return text, usage


class MockBackend(LLMBackend):
    """Deterministic offline backend. Recognizes the task from marker tokens in
    the prompt and returns plausible structured JSON so the pipeline runs end to
    end without a key. Token counts are estimated from text length."""

    def _usage(self, prompt: str, response: str) -> dict:
        approx_in = max(1, len(prompt) // 4)
        approx_out = max(1, len(response) // 4)
        return {
            "input_tokens": approx_in,
            "output_tokens": approx_out,
            "total_tokens": approx_in + approx_out,
        }

    def complete(self, prompt: str, *, system: str | None = None) -> tuple[str, dict]:
        # Heuristic mock: flag exec/eval/pickle/md5/shell patterns; otherwise clean.
        lowered = prompt.lower()
        if "task: detect" in lowered:
            # Offline stub: flag the first unit if any known sink pattern appears in
            # the batch prompt. Enough to exercise the triage plumbing; not fidelity.
            candidates = []
            if re.search(r"func_body|generate_function", prompt):
                candidates.append({
                    "unit_index": 0,
                    "rule_id": "codeguard-py-code-injection-exec",
                    "weakness_class": "CWE-94",
                    "line_hint": self._first_line_with(prompt, ["exec(", "compile("]),
                    "why": "compile()/exec() of a caller-supplied string.",
                })
            resp = json.dumps({"candidates": candidates})
            return resp, self._usage(prompt, resp)

        if "task: triage" in lowered:
            resp = json.dumps({"results": [{
                "candidate_index": 0,
                "verdict": "needs-review",
                "severity": "high",
                "title": "Mock finding",
                "rationale": "Mock triage rationale (offline stub).",
                "evidence": [{"file": "x", "line": 0, "quote": ""}],
            }]})
            return resp, self._usage(prompt, resp)

        resp = json.dumps({"candidates": []})
        return resp, self._usage(prompt, resp)

    @staticmethod
    def _first_line_with(prompt: str, needles: list[str]) -> int:
        for i, line in enumerate(prompt.splitlines(), start=1):
            if any(n in line for n in needles):
                m = re.match(r"\s*(\d+)\s*\|", line)
                if m:
                    return int(m.group(1))
        return 0


def make_backend(model: str, scratch_cwd: Path, backend: str | None = None) -> LLMBackend:
    which = (os.environ.get("FOUNDRY_LLM") or backend or "cursor").lower()
    if which == "mock":
        return MockBackend(model=model, scratch_cwd=scratch_cwd)
    if which == "bedrock":
        return BedrockBackend(model=model, scratch_cwd=scratch_cwd)
    return CursorBackend(model=model, scratch_cwd=scratch_cwd)
