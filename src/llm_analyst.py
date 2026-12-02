"""AI alert analyst (Groq).

Turns a structured alert into a short plain-English explanation plus a
remediation checklist. Design rules:
  - The LLM only EXPLAINS. Detection and attack type come from our models.
  - It receives only the alert's facts (no ground truth, no raw traffic).
  - Called on demand, cached (memory + disk), short timeout, one retry.
  - If Groq is unavailable for any reason, a template explanation is returned,
    so the dashboard and demo never break.

The API key is read from GROQ_API_KEY in the project's .env file.
"""
import hashlib
import json
import os
import re
import time

from src import config as C

CACHE_PATH = C.MODELS_DIR / "llm_cache.json"
_memory_cache: dict = {}

# Plain-English meaning of each feature, so the LLM can explain "why" correctly
FEATURE_GLOSSARY = {
    "Header_Length": "average packet header length",
    "Protocol Type": "protocol number (e.g. 6 = TCP, 17 = UDP, 1 = ICMP)",
    "Time_To_Live": "average IP time-to-live of packets",
    "Rate": "packet rate (packets per second)",
    "fin_flag_number": "share of packets with the TCP FIN flag",
    "syn_flag_number": "share of packets with the TCP SYN flag",
    "rst_flag_number": "share of packets with the TCP RST flag",
    "psh_flag_number": "share of packets with the TCP PSH flag",
    "ack_flag_number": "share of packets with the TCP ACK flag",
    "ece_flag_number": "share of packets with the TCP ECE flag",
    "cwr_flag_number": "share of packets with the TCP CWR flag",
    "HTTP": "share of HTTP traffic", "HTTPS": "share of HTTPS traffic",
    "DNS": "share of DNS traffic", "SSH": "share of SSH traffic", "IRC": "share of IRC traffic",
    "TCP": "share of TCP packets", "UDP": "share of UDP packets", "DHCP": "share of DHCP traffic",
    "ARP": "share of ARP packets", "ICMP": "share of ICMP packets", "IGMP": "share of IGMP packets",
    "IPv": "share of IP packets", "LLC": "share of LLC (link-layer) frames",
    "Min": "smallest packet size", "Max": "largest packet size",
    "AVG": "average packet size", "Std": "spread of packet sizes",
    "Tot size": "average packet length", "IAT": "time between packets",
    "Variance": "variance of packet sizes",
}

SYSTEM_PROMPT = """You are a security analyst assistant for an IoT network intrusion detection system.
You receive ONE alert produced by machine-learning models (an autoencoder anomaly detector and an
attack-type classifier). Explain it to a busy analyst.

Rules:
- Use ONLY the facts in the alert. Do not invent IP addresses, device names, times or numbers.
- The attack type and severity were decided by the models; do not change them. If the type is
  "Unknown" or confidence is low, say the type is uncertain.
- "times_normal_error" means how many times larger the autoencoder's reconstruction error is on
  that feature than on normal traffic: larger = more unusual.
- Remediation steps must be concrete, short and appropriate for the attack type on an IoT network.

Reply with JSON only, exactly these keys:
{"summary": "1-2 sentences: what is probably happening and how serious it is",
 "why_flagged": "1 sentence: which features were abnormal and what that suggests",
 "remediation": ["3 or 4 short, concrete steps, most urgent first"],
 "caveat": "one short sentence on uncertainty, or empty string"}"""


def _llm_view(alert: dict) -> dict:
    """The facts the LLM is allowed to see (no ground truth)."""
    return {
        "attack_type": alert["attack_type"],
        "severity": alert["severity"],
        "alert_tier": alert["tier"],
        "mitre_technique": alert["mitre_technique"],
        "detected_by": alert["detected_by"],
        "classifier_confidence": alert["classifier_confidence"],
        "anomaly_score_vs_threshold": alert["score_vs_threshold"],
        "top_abnormal_features": [
            {**f, "meaning": FEATURE_GLOSSARY.get(f["feature"], "")}
            for f in alert["top_abnormal_features"]],
    }


def _key(view: dict) -> str:
    return hashlib.sha256(json.dumps(view, sort_keys=True).encode()).hexdigest()[:16]


def _load_disk_cache() -> dict:
    try:
        return json.loads(CACHE_PATH.read_text())
    except (OSError, ValueError):
        return {}


def _save_disk_cache(key: str, value: dict) -> None:
    try:
        data = _load_disk_cache()
        data[key] = value
        CACHE_PATH.parent.mkdir(parents=True, exist_ok=True)
        CACHE_PATH.write_text(json.dumps(data, indent=1))
    except OSError:
        pass


def _api_key() -> str | None:
    try:
        from dotenv import load_dotenv
        load_dotenv(C.ROOT / ".env")
    except ImportError:
        pass
    return os.environ.get("GROQ_API_KEY")


def template_explanation(alert: dict, reason: str = "") -> dict:
    """Fallback used when the LLM is unavailable: built only from the alert's fields."""
    feats = ", ".join(f"{f['feature']} ({FEATURE_GLOSSARY.get(f['feature'], 'feature')}, "
                      f"{f['times_normal_error']}x normal error)"
                      for f in alert["top_abnormal_features"])
    t = alert["attack_type"]
    what = ("unusual traffic of an unknown type" if t == "Unknown"
            else f"{t} activity ({alert['mitre_technique']})")
    return {
        "summary": f"{alert['severity']}-severity alert: the models detected {what}.",
        "why_flagged": f"Flagged by {alert['detected_by'].lower()}; most abnormal features: {feats}.",
        "remediation": C.REMEDIATION.get(t, C.REMEDIATION["Unknown"]),
        "caveat": ("Attack type is uncertain." if t == "Unknown" or
                   alert["classifier_confidence"] < C.CLF_CONFIDENCE else ""),
        "source": "template", "model": None, "latency_s": 0.0, "error": reason,
    }


def _parse(text: str) -> dict:
    m = re.search(r"\{.*\}", text, re.S)
    data = json.loads(m.group(0) if m else text)
    rem = data.get("remediation", [])
    if isinstance(rem, str):
        rem = [r.strip("-• ").strip() for r in rem.split("\n") if r.strip()]
    out = {"summary": str(data.get("summary", "")).strip(),
           "why_flagged": str(data.get("why_flagged", "")).strip(),
           "remediation": [str(r).strip() for r in rem][:5],
           "caveat": str(data.get("caveat", "") or "").strip()}
    if not out["summary"] or not out["remediation"]:
        raise ValueError("LLM reply missing summary or remediation")
    return out


def _call_groq(view: dict, model: str, api_key: str) -> str:
    from groq import Groq
    client = Groq(api_key=api_key, timeout=C.GROQ_TIMEOUT_S, max_retries=1)
    messages = [{"role": "system", "content": SYSTEM_PROMPT},
                {"role": "user", "content": "Alert:\n" + json.dumps(view, indent=2)}]
    base = dict(model=model, messages=messages, temperature=0.2,
                max_completion_tokens=C.GROQ_MAX_TOKENS)
    # Prefer JSON mode + low reasoning effort; fall back to a plain call if the
    # model/SDK doesn't accept those options.
    for extra in ({"response_format": {"type": "json_object"}, "reasoning_effort": "low"},
                  {"response_format": {"type": "json_object"}}, {}):
        try:
            resp = client.chat.completions.create(**base, **extra)
            return resp.choices[0].message.content or ""
        except Exception as e:  # noqa: BLE001
            msg = str(e).lower()
            if any(w in msg for w in ("reasoning_effort", "response_format", "json")) and extra:
                continue
            raise
    raise RuntimeError("Groq call failed")


def explain_alert(alert: dict, use_cache: bool = True) -> dict:
    """Explanation for one alert. Always returns a dict with summary, why_flagged,
    remediation, caveat, source ('groq', 'cache' or 'template'), model, latency_s, error."""
    view = _llm_view(alert)
    key = _key(view)
    if use_cache:
        if key in _memory_cache:
            return {**_memory_cache[key], "source": "cache"}
        disk = _load_disk_cache()
        if key in disk:
            _memory_cache[key] = disk[key]
            return {**disk[key], "source": "cache"}

    api_key = _api_key()
    if not api_key:
        return template_explanation(alert, "GROQ_API_KEY not set in .env")

    last_err = ""
    for model in C.GROQ_MODELS:
        t0 = time.time()
        try:
            text = _call_groq(view, model, api_key)
            out = _parse(text) | {"source": "groq", "model": model,
                                  "latency_s": round(time.time() - t0, 2), "error": ""}
            _memory_cache[key] = out
            _save_disk_cache(key, out)
            return out
        except Exception as e:  # noqa: BLE001  (network, auth, rate limit, bad JSON...)
            last_err = f"{model}: {type(e).__name__}: {str(e)[:200]}"
    return template_explanation(alert, last_err)
