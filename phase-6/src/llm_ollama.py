"""Local LLM investigator for the assessment report (Ollama, small model such as qwen2.5:1.5b).

Rules this provider enforces:
  * local only: talks to an Ollama server on the SOC host; no cloud API.
  * the model only EXPLAINS the evidence it is given (deterministic correlation from ai_investigation);
    it never sets risk levels, compliance status or metrics.
  * every answer is checked: an IP address or Windows event ID that is not in the evidence is flagged,
    so an invented detail is visible to the reader instead of silently printed.
  * answers are cached per incident fingerprint (reports/llm_cache.json), so regenerating a report is fast. Totals of
    normal traffic grow every minute and are left out of the fingerprint; an answer that quotes such a total is not reused
    once the total has changed.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import threading
import time
from pathlib import Path
from typing import Any, Dict, List

import requests

from ai_investigation import Investigator, register_provider

IN_DOCKER = Path("/.dockerenv").exists()
OLLAMA_URL = os.environ.get("SENTINEL_OLLAMA_URL", "http://host.docker.internal:11434" if IN_DOCKER else "http://127.0.0.1:11434").rstrip("/")
MODEL = os.environ.get("SENTINEL_LLM_MODEL", "qwen2.5:1.5b")
TIMEOUT = float(os.environ.get("SENTINEL_LLM_TIMEOUT_SECONDS", "150"))
CACHE_FILE = Path(os.environ.get("SENTINEL_LLM_CACHE", str(Path(__file__).resolve().parents[1] / "reports" / "llm_cache.json")))
PROMPT_VERSION = "v3"
KEEP_ALIVE = os.environ.get("SENTINEL_LLM_KEEP_ALIVE", "30m")  # the model stays in RAM (~1.1 GB) this long after use
_LOCK = threading.Lock()

SYSTEM = (
    "You are a SOC analyst assistant inside Sentinel-AI, a security monitoring prototype. "
    "You explain detections to managers and analysts in plain English. "
    "Use ONLY the evidence given. Do not invent IP addresses, user names, hosts, event IDs, numbers or tools. "
    "If the evidence says the data is replay/test traffic, say clearly that it is not a real incident. "
    "Do not decide risk level or compliance status. Keep each field to 1-3 short sentences."
)

IPV4 = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
FIELDS = ("explanation", "why_suspicious", "scenario", "impact")
# Structured-output schema: constrains the small model to the four fields (plain format="json" sometimes looped
# until Ollama aborted with "token repeat limit reached").
SCHEMA = {"type": "object", "properties": {k: {"type": "string"} for k in FIELDS}, "required": list(FIELDS)}
EVENT_ID = re.compile(r"\b(?:Event(?: ID)?\s*)(\d{3,5})\b", re.I)


def _load_cache() -> Dict[str, Any]:
    try:
        return json.loads(CACHE_FILE.read_text(encoding="utf-8"))
    except Exception:
        return {}


def _save_cache(c: Dict[str, Any]) -> None:
    try:
        CACHE_FILE.parent.mkdir(parents=True, exist_ok=True)
        tmp = CACHE_FILE.with_suffix(".tmp")
        tmp.write_text(json.dumps(c, indent=1), encoding="utf-8")
        tmp.replace(CACHE_FILE)
    except OSError:
        pass


def _evidence_text(inc: Dict[str, Any]) -> str:
    lines = [f"Incident type: {inc.get('type')}", f"Summary: {inc.get('summary')}",
             f"Data origin: {'LIVE traffic/logs' if inc.get('live') else 'REPLAY/TEST data (not a real incident)'}",
             f"Detector severity: {inc.get('severity')}", f"MITRE tactic: {inc.get('tactic') or 'not mapped'}",
             "Evidence and correlation checks already performed:"]
    lines += [f"- {e}" for e in inc.get("evidence") or []]
    steps = (inc.get("agent") or {}).get("steps") or []
    if steps:
        lines.append("Read-only investigation agent findings:")
        lines += [f"- {s.get('tool')}({s.get('arg')}): {s.get('summary')}" for s in steps]
    return "\n".join(lines)


# Totals of scored and normal connections. Alert counts, addresses, scores and every other detail stay in the fingerprint.
RUNNING_TOTAL = re.compile(r"\d+(?= scored network flows)|(?<=scored network flows \()\d+(?= as source)|(?<='BENIGN': )\d+|(?<='benign': )\d+")


def _still_true(cached: Dict[str, Any], evidence: str) -> bool:
    """False when the cached answer quotes a running total that has changed since it was written."""
    now = set(RUNNING_TOTAL.findall(evidence))
    # 1,234 and 1234 are the same number
    said = set(re.findall(r"\d+", re.sub(r"(?<=\d),(?=\d{3}\b)", "", " ".join(str(cached.get(k) or "") for k in ("text", "scenario", "impact")))))
    return not (set(cached.get("running_totals") or []) - now) & said


LOOPBACK = re.compile(r"(?<![\w.:])(?:127\.0\.0\.1|::1)(?![\w:])")
DOMAIN_SEP = re.compile(r"(?<=[\w-])\\(?=[A-Za-z])")


def prepare_prompt(prompt: str) -> str:
    """HOST\\user is written HOST/user: inside JSON output the small model turns the backslash into an escape and mangles the
    name. And it called ::1 an outside address, so the meaning of loopback is stated when one appears."""
    note = ("Note: 127.0.0.1 and ::1 are loopback addresses. The activity came from the same computer, not from outside.\n"
            if LOOPBACK.search(prompt) else "")
    return note + DOMAIN_SEP.sub("/", prompt)


# Text of the answer being generated, by caller key, so the dashboard can show it while the model is still writing.
PARTIAL: Dict[str, str] = {}
_WARMING = threading.Lock()


def partial_fields(key: str, names: "tuple[str, ...]") -> Dict[str, str]:
    raw = PARTIAL.get(key) or ""
    out = {}
    for n in names:
        m = re.search(r'"' + re.escape(n) + r'"\s*:\s*"((?:[^"\\]|\\.)*)', raw)
        if m:
            out[n] = re.sub(r"\\(.)", lambda x: {"n": " ", "t": " "}.get(x.group(1), x.group(1)), m.group(1))
    return out


def warm() -> bool:
    """Load the model in the background (no text is generated). False when a load is already running."""
    if not _WARMING.acquire(blocking=False):
        return False

    def work() -> None:
        try:
            requests.post(f"{OLLAMA_URL}/api/generate", timeout=TIMEOUT,
                          json={"model": MODEL, "keep_alive": KEEP_ALIVE, "options": {"num_ctx": 2048}})
        except requests.RequestException:
            pass
        finally:
            _WARMING.release()
    threading.Thread(target=work, name="llm-warm", daemon=True).start()
    return True


def _unsupported(text: str, evidence: str) -> List[str]:
    bad = [ip for ip in set(IPV4.findall(text)) if ip not in evidence]
    bad += [f"Event {e}" for e in set(EVENT_ID.findall(text)) if e not in evidence]
    return sorted(bad)


def cache_get(key: str) -> Any:
    with _LOCK:
        return _load_cache().get(key)


def cache_put(key: str, value: Any) -> None:
    with _LOCK:
        cache = _load_cache()
        cache[key] = value
        if len(cache) > 400:
            for k in list(cache)[: len(cache) - 400]:
                cache.pop(k, None)
        _save_cache(cache)


class OllamaInvestigator(Investigator):
    name = "ollama"

    def __init__(self) -> None:
        r = requests.get(f"{OLLAMA_URL}/api/tags", timeout=5)
        r.raise_for_status()
        names = [m.get("name") for m in r.json().get("models", [])]
        if MODEL not in names and f"{MODEL}:latest" not in names:
            raise RuntimeError(f"model {MODEL} not pulled on the Ollama server")
        self.model = MODEL
        self.enabled = True
        self.calls = 0
        self.cache_hits = 0

    def status(self) -> Dict[str, Any]:
        return {"enabled": True, "provider": "ollama (local)", "model": self.model, "endpoint": OLLAMA_URL,
                "message": "Local LLM enabled", "prompt_version": PROMPT_VERSION}

    def ask(self, prompt: str) -> str:
        """Raw JSON-mode call used by the investigation agent's planner (tool choice only). Cached by prompt."""
        key = "ask:" + hashlib.sha256(f"{PROMPT_VERSION}|{self.model}|{prompt}".encode()).hexdigest()
        with _LOCK:
            hit = _load_cache().get(key)
        if isinstance(hit, str):
            self.cache_hits += 1
            return hit
        r = requests.post(f"{OLLAMA_URL}/api/generate", timeout=TIMEOUT, json={
            "model": self.model, "system": "You plan read-only security investigations. Answer with JSON only.",
            "prompt": prepare_prompt(prompt), "format": "json", "stream": False, "keep_alive": KEEP_ALIVE,
            "options": {"temperature": 0.0, "num_ctx": 2048, "num_predict": 160, "seed": 7}})
        r.raise_for_status()
        self.calls += 1
        out = r.json().get("response") or "{}"
        self._store(key, out)
        return out

    def _store(self, key: str, value: Any) -> None:
        cache_put(key, value)

    def generate_fields(self, prompt: str, schema: Dict[str, Any], partial_key: str = "") -> "tuple[Dict[str, Any], Any]":
        """Structured call for other modules (e.g. the dashboard alert explainer): returns (fields, eval_tokens)."""
        body = self._generate(prompt, schema, partial_key)
        try:
            out = json.loads(body.get("response") or "{}")
        except ValueError:
            out = {}
        return (out if isinstance(out, dict) else {}), body.get("eval_count")

    def _generate(self, prompt: str, schema: Any = None, partial_key: str = "") -> Dict[str, Any]:
        """One structured call; on an Ollama 500 (e.g. repeat-limit abort) retry once with another seed."""
        last = None
        for seed, temp in ((7, 0.2), (23, 0.4)):
            r = requests.post(f"{OLLAMA_URL}/api/generate", timeout=TIMEOUT, json={
                "model": self.model, "system": SYSTEM, "prompt": prepare_prompt(prompt), "format": schema or SCHEMA,
                "stream": bool(partial_key), "keep_alive": KEEP_ALIVE, "options": {"temperature": temp, "num_ctx": 2048, "num_predict": 380, "seed": seed,
                                                 "repeat_penalty": 1.1}}, stream=bool(partial_key))
            if r.status_code < 500:
                r.raise_for_status()
                if not partial_key:
                    return r.json()
                body = self._read_stream(r, partial_key)
                if body is not None:
                    return body
            last = r
        last.raise_for_status()
        return {}

    @staticmethod
    def _read_stream(r: Any, key: str) -> Any:
        """Collect a streamed answer, exposing the text so far in PARTIAL. None when Ollama aborted mid-answer."""
        text = ""
        try:
            for line in r.iter_lines():
                d = json.loads(line) if line else {}
                if d.get("error"):
                    return None
                text += d.get("response") or ""
                PARTIAL[key] = text
                if d.get("done"):
                    return {**d, "response": text}
            return None
        finally:
            PARTIAL.pop(key, None)

    def explain(self, inc: Dict[str, Any]) -> Dict[str, Any]:
        evidence = _evidence_text(inc)
        key = hashlib.sha256(f"{PROMPT_VERSION}|{self.model}|{RUNNING_TOTAL.sub('#', evidence)}".encode()).hexdigest()
        with _LOCK:
            cache = _load_cache()
            if isinstance(cache.get(key), dict) and _still_true(cache[key], evidence):
                self.cache_hits += 1
                return {**cache[key], "cached": True}
        prompt = (evidence + "\n\nFill the JSON fields: explanation (what the detection means in plain language), "
                  "why_suspicious (why this activity was flagged, citing the evidence), scenario (the most likely attack "
                  "scenario, or why it is only a test), impact (the potential impact on the organisation if it were real). "
                  "Keep each field to 1-3 sentences.")
        t0 = time.monotonic()
        body = self._generate(prompt)
        self.calls += 1
        try:
            out = json.loads(body.get("response") or "{}")
        except ValueError:
            out = {"explanation": str(body.get("response") or "")[:600]}
        if not isinstance(out, dict):
            out = {"explanation": str(out)[:600]}
        fields = {k: " ".join(str(out.get(k) or "").split())[:600] for k in FIELDS}
        all_text = " ".join(fields.values())
        flags = _unsupported(all_text, evidence)
        text = fields["explanation"]
        if fields["why_suspicious"]:
            text += " Why flagged: " + fields["why_suspicious"]
        res = {"status": "ok", "text": text or "(empty answer)", "scenario": fields["scenario"], "impact": fields["impact"],
               "unsupported_details": flags, "model": self.model, "seconds": round(time.monotonic() - t0, 1),
               "eval_tokens": body.get("eval_count"), "running_totals": sorted(set(RUNNING_TOTAL.findall(evidence)))}
        if flags:
            res["text"] += f" [Check: the model mentioned {', '.join(flags)}, which is not in the evidence.]"
        self._store(key, res)
        return res


register_provider("ollama", OllamaInvestigator)
