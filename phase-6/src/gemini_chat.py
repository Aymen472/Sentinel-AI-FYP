"""Google Gemini as the planner of "Ask Sentinel" and "Investigate" (the default cloud model; it has a free tier).

Only the model call differs from claude_chat.py. The read-only tools, the masking, the daily limit, the number checks and
the local fallback are shared. The REST "interactions" endpoint is used in stateless mode: store=false asks Google not to
keep the conversation for later turns, so the whole masked conversation is sent in every round.

On the free tier Google may use submitted data to improve its products (ai.google.dev/gemini-api/docs/pricing, read on
2026-12-19). That is one more reason why names and addresses are masked before anything leaves this PC.
"""
from __future__ import annotations

import os
import time
from typing import Any, Callable, Dict, List, Optional

import requests

import claude_chat as CC

URL = "https://generativelanguage.googleapis.com/v1beta/interactions"
MODEL = os.environ.get("SENTINEL_GEMINI_MODEL") or "gemini-3.8-flash"
# Used when the main model is slow, overloaded or out of quota (free-tier limits are counted per model).
FALLBACK = os.environ.get("SENTINEL_GEMINI_FALLBACK_MODEL") or "gemini-3.5-flash-lite"
TOOLS = [{"type": "function", "name": t["name"], "description": t["description"], "parameters": t["input_schema"]} for t in CC.TOOLS]
# On 2026-12-19 gemini-3.8-flash took 39 s or more per call on the free tier, gemini-3.5-flash-lite 1 to 2 s.
MAIN_TIMEOUT = 20
PAUSE_SECONDS = 600
_PAUSE = {"until": 0.0}
LAST_ROUND = ("No more lookups are possible. Answer the question now, only from the results above. If they do not hold the answer, "
              "say that the data was not found.")
NEW_KEY = "run scripts\\set_gemini_key.ps1 with a new key"


def api_key() -> str:
    return (os.environ.get("GEMINI_API_KEY") or "").strip()


def _problem(r: Any) -> str:
    """Short reason from an HTTP error. The key and the server's own text are never repeated."""
    try:
        body = r.json()
        err = (body[0] if isinstance(body, list) and body else body).get("error") or {}  # this endpoint wraps errors in a list
        text = f"{err.get('status') or err.get('code') or ''} {err.get('message') or ''} {err.get('details') or ''}".lower()
    except (ValueError, AttributeError):
        text = ""
    if r.status_code == 401 or "api key" in text or "api_key" in text:
        return f"the Gemini key is wrong or expired; {NEW_KEY}"
    if r.status_code == 403:
        return "Google refused this Gemini key or project; check it in aistudio.google.com"
    if r.status_code == 404:
        return f"the Gemini model {MODEL} is not available; set SENTINEL_GEMINI_MODEL to a current one"
    if r.status_code == 429:
        return "the Gemini free limit is used up for now; try again later"
    return f"Gemini error {r.status_code}"


class GeminiSession(CC.Session):
    """Same masking, tools and checks as CC.Session; `client` is anything with requests' post()."""

    provider = "gemini"

    def _connect(self) -> Any:
        if not api_key():
            raise RuntimeError("no Gemini API key is set")
        return requests.Session()

    def _post(self, body: Dict[str, Any]) -> Dict[str, Any]:
        """One call. When the main model is slow, overloaded or out of quota, the second model takes over, and the main one is
        left alone for a while so that the next questions do not wait for it again."""
        retried = False
        while True:
            main, r = self.model != FALLBACK, None
            try:
                r = self.client.post(URL, json={"model": self.model, **body}, timeout=MAIN_TIMEOUT if main else 60,
                                     headers={"x-goog-api-key": api_key(), "Content-Type": "application/json"})
                if r.status_code == 200:
                    return r.json()
                switch, reason = r.status_code in (429, 500, 502, 503, 504), _problem(r)
            except requests.ConnectTimeout:
                switch, reason = False, "no internet connection to Gemini"
            except requests.Timeout:
                switch, reason = True, "Gemini did not answer in time"
            except requests.RequestException:
                switch, reason = False, "no internet connection to Gemini"
            if not main and not retried and r is not None and r.status_code in (500, 502, 503, 504):
                retried = True
                time.sleep(2)
                continue
            if not (main and switch):
                raise RuntimeError(reason)
            _PAUSE["until"] = time.monotonic() + PAUSE_SECONDS
            self.model = FALLBACK

    def run(self, system: str, messages: List[Dict[str, Any]], schema: Optional[Dict[str, Any]] = None,
            effort: str = "low", on_step: Optional[Callable[[List[Dict[str, Any]]], None]] = None) -> str:
        t0 = time.monotonic()
        self.model = FALLBACK if time.monotonic() < _PAUSE["until"] else MODEL
        history = [{"type": "user_input" if m["role"] == "user" else "model_output", "content": [{"type": "text", "text": m["content"]}]}
                   for m in messages]
        resp: Dict[str, Any] = {}
        rounds = 0
        try:
            for rounds in range(1, CC.MAX_ROUNDS + 1):
                if rounds == CC.MAX_ROUNDS:  # seen on 2026-12-19: flash-lite can ask for another lookup although tool_choice is "none"
                    history.append({"type": "user_input", "content": [{"type": "text", "text": LAST_ROUND}]})
                cfg = {"thinking_level": effort, "max_output_tokens": 8000, "tool_choice": "none" if rounds == CC.MAX_ROUNDS else "auto"}
                body: Dict[str, Any] = {"store": False, "system_instruction": system, "tools": TOOLS, "input": history, "generation_config": cfg}
                if schema:
                    body["response_format"] = {"type": "text", "mime_type": "application/json", "schema": schema}
                resp = self._post(body)
                u = resp.get("usage") or {}
                cached = u.get("total_cached_tokens") or 0
                self.usage["input"] += (u.get("total_input_tokens") or 0) - cached
                self.usage["cache_read"] += cached
                self.usage["output"] += (u.get("total_output_tokens") or 0) + (u.get("total_thought_tokens") or 0)
                steps = resp.get("steps") or []
                calls = [s for s in steps if s.get("type") == "function_call"]
                if not calls or rounds == CC.MAX_ROUNDS:
                    break
                history += steps  # unchanged: the thought steps carry signatures that the next round needs
                for i, c in enumerate(calls):
                    text, err = self._execute(str(c.get("name")), c.get("arguments"), i)
                    history.append({"type": "function_result", "name": c.get("name"), "call_id": c.get("id"),
                                    "result": [{"type": "text", "text": ("ERROR: " if err else "") + text}]})
                if on_step:
                    on_step(self.steps)
        finally:
            self.seconds = round(time.monotonic() - t0, 1)
            CC._log_usage({"kind": self.kind, "model": self.model, "rounds": rounds, "tools": [s["tool"] for s in self.steps], **self.usage})
        raw = "".join(c.get("text") or "" for s in resp.get("steps") or [] if s.get("type") == "model_output"
                      for c in s.get("content") or [] if c.get("type") == "text").strip()
        if not raw:
            raise RuntimeError(f"Gemini gave no answer ({resp.get('status')})")
        if resp.get("status") == "incomplete":
            if schema:
                raise RuntimeError("the Gemini answer was cut off")
            raw += " [The answer was cut off at the length limit.]"
        return raw
