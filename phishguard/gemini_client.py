"""Thin Gemini wrapper (google-genai SDK): multimodal input, JSON parsing, optional Google Search grounding."""
import json
import os
import re
import time


def parse_json(text: str) -> dict:
    text = (text or "").strip()
    text = re.sub(r"^```(?:json)?|```$", "", text, flags=re.M).strip()
    try:
        return json.loads(text)
    except json.JSONDecodeError:
        m = re.search(r"\{.*\}", text, re.S)
        if m:
            try:
                return json.loads(m.group(0))
            except json.JSONDecodeError:
                pass
    return {"_parse_error": True, "_raw": text[:500]}


class GeminiClient:
    def __init__(self, api_key=None, model=None):
        from google import genai  # lazy import so heuristics/baseline work without the SDK
        from google.genai import types
        key = api_key or os.getenv("GEMINI_API_KEY") or os.getenv("GOOGLE_API_KEY")
        if not key:
            raise RuntimeError("Set GEMINI_API_KEY (free key: https://aistudio.google.com/apikey)")
        self._types = types
        # Without a timeout a stalled request blocks forever (the web UI then sits on 'Analyzing...').
        self.client = genai.Client(api_key=key, http_options=types.HttpOptions(timeout=int(os.getenv('GEMINI_TIMEOUT_S', '45')) * 1000))
        # Model names change over time: override with GEMINI_MODEL if this one is retired.
        self.model = model or os.getenv("GEMINI_MODEL", "gemini-3.8-flash")
        # Tried in order if the chosen model is retired / not found (gemini-3.5-flash is deprecated but still routed).
        self._fallbacks = [m for m in ("gemini-3.8-flash", "gemini-3.5-flash") if m != self.model]

    def generate_json(self, prompt, images=(), search=False, system=None, retries=1):
        """Returns (dict, sources). With search=True, Gemini may ground on Google Search and
        `sources` lists [{'title','uri'}]. (Grounding and forced-JSON mode can't be combined, so JSON is prompted.)"""
        t = self._types
        cfg = dict(system_instruction=system, temperature=0.0)
        if search:
            cfg["tools"] = [t.Tool(google_search=t.GoogleSearch())]
        else:
            cfg["response_mime_type"] = "application/json"
        last, attempt, switched = None, 0, 0
        while attempt <= retries:
            try:
                resp = self.client.models.generate_content(
                    model=self.model, contents=[prompt, *images], config=t.GenerateContentConfig(**cfg))
                return parse_json(resp.text), self._sources(resp)
            except Exception as ex:
                last, msg = ex, str(ex).lower()
                if any(k in msg for k in ("not found", "404", "no longer available")) and self._fallbacks and switched < 2:
                    self.model, switched = self._fallbacks.pop(0), switched + 1  # retired model: switch, don't count as a retry
                    continue
                if any(k in msg for k in ("429", "resource_exhausted", "quota", "rate limit")):
                    raise RuntimeError(f"Gemini quota/rate limit reached ({self.model}). Wait a minute (or until your daily quota resets), "
                                       f"or try another model via GEMINI_MODEL. Details: {str(ex)[:150]}")
                if any(k in msg for k in ("api key", "api_key", "permission", "401", "403", "invalid argument", "400")):
                    break  # bad key / bad request: retrying cannot help, so report it right away
                attempt += 1
                if attempt <= retries:
                    time.sleep(1.5 * attempt)
        raise RuntimeError(f"Gemini call failed ({self.model}): {last}")

    @staticmethod
    def _sources(resp):
        out = []
        try:
            for ch in resp.candidates[0].grounding_metadata.grounding_chunks or []:
                out.append({"title": ch.web.title, "uri": ch.web.uri})
        except Exception:
            pass
        return out
