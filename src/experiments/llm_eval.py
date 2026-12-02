"""Quality check of the AI alert analyst on ~20 real alerts.

Picks High-tier alerts from the demo scenario (spread across attack types),
asks Groq to explain each, and runs automatic checks:
  - valid reply (parsed JSON with summary + 3-5 remediation steps)
  - consistent with the alert (mentions the attack type or ATT&CK ID, does not
    claim a different attack type)
  - grounded (mentions at least one of the alert's top abnormal features)
  - no invented details (no IP addresses / MAC addresses)
  - latency
It also writes reports/llm_eval.md with every explanation and empty columns
for an optional manual 1-5 rating (accuracy, usefulness).

Run:  python -m src.experiments.llm_eval      (about 1-2 minutes, ~20 API calls)
"""
import json
import re
import time

import numpy as np
import pandas as pd

from src import config as C
from src.live import LiveDetector, build_scenario, make_alert
from src.llm_analyst import explain_alert

N_ALERTS = 20
TYPE_WORDS = {"DDoS": ["ddos", "distributed denial"], "DoS": ["dos", "denial of service", "denial-of-service"],
              "Mirai": ["mirai", "botnet"], "Recon": ["recon", "scan"],
              "BruteForce": ["brute", "password", "credential", "login"],
              "Web": ["web", "sql", "injection", "xss", "http"],
              "Spoofing": ["spoof", "arp", "dns", "man-in-the-middle", "mitm"],
              "Unknown": ["unknown", "uncertain", "unclear"]}
CONFLICT_TERMS = {"DDoS": r"\bddos\b", "DoS": r"\bdos\b", "Mirai": r"mirai",
                  "Recon": r"reconnaissance|port scan", "BruteForce": r"brute[- ]force",
                  "Web": r"sql injection|\bxss\b|web attack", "Spoofing": r"spoofing"}
IP_RE = re.compile(r"\b\d{1,3}(?:\.\d{1,3}){3}\b|\b(?:[0-9a-f]{2}:){5}[0-9a-f]{2}\b", re.I)


def pick_alerts(det: LiveDetector) -> list[dict]:
    stream = build_scenario()
    scored = pd.concat([det.score(stream.iloc[i:i + 200]) for i in range(0, len(stream), 200)],
                       ignore_index=True)
    flagged = scored[scored["tier_hybrid"] == "High"].reset_index(drop=True)
    alerts = [make_alert(r, "High", i + 1, det.th) for i, r in flagged.iterrows()]
    # Spread across attack types: round-robin over types, random order within a type
    rng = np.random.default_rng(C.SEED)
    by_type = {}
    for a in alerts:
        by_type.setdefault(a["attack_type"], []).append(a)
    for v in by_type.values():
        rng.shuffle(v)
    picked = []
    while len(picked) < N_ALERTS and any(by_type.values()):
        for t in sorted(by_type):
            if by_type[t] and len(picked) < N_ALERTS:
                picked.append(by_type[t].pop())
    # Also include one false alarm if there is one, to see how the LLM handles it
    fa = [a for a in alerts if not a["is_true_attack"]]
    if fa and not any(not a["is_true_attack"] for a in picked):
        picked[-1] = fa[0]
    return picked


def checks(alert: dict, exp: dict) -> dict:
    text = " ".join([exp["summary"], exp["why_flagged"], " ".join(exp["remediation"]),
                     exp.get("caveat", "")]).lower()
    # LLMs often use typographic hyphens (e.g. "Denial‑of‑Service"); normalise them
    for h in ("\u2010", "\u2011", "\u2012", "\u2013", "\u2014"):
        text = text.replace(h, "-")
    t = alert["attack_type"]
    mentions_type = any(w in text for w in TYPE_WORDS.get(t, [t.lower()])) or \
        alert["mitre_technique"].split()[0].lower() in text
    # Does the summary claim a clearly different attack type? (flood types count as one family)
    flood = {"DDoS", "DoS", "Mirai"}
    other_types = [o for o, pat in CONFLICT_TERMS.items()
                   if o != t and not (t in flood and o in flood)
                   and re.search(pat, exp["summary"].lower())]
    feats = [f["feature"].lower() for f in alert["top_abnormal_features"]]
    from src.llm_analyst import FEATURE_GLOSSARY
    meanings = [FEATURE_GLOSSARY.get(f["feature"], "").split("(")[0].strip().lower()
                for f in alert["top_abnormal_features"]]
    grounded = any(f in text for f in feats) or any(m and m in text for m in meanings)
    return {
        "valid_reply": exp["source"] in ("groq", "cache") and 3 <= len(exp["remediation"]) <= 5,
        "consistent_type": mentions_type and not other_types,
        "grounded_in_features": grounded,
        "no_invented_details": not IP_RE.search(text),
    }


def main() -> None:
    det = LiveDetector()
    alerts = pick_alerts(det)
    print(f"Explaining {len(alerts)} High alerts: "
          f"{pd.Series([a['attack_type'] for a in alerts]).value_counts().to_dict()}")
    rows = []
    for a in alerts:
        exp = explain_alert(a)
        c = checks(a, exp)
        rows.append({"alert": a, "exp": exp, "checks": c})
        flag = "OK " if all(c.values()) else "CHECK"
        print(f"  [{flag}] window {a['window']:>5} {a['attack_type']:<10} via {exp['source']:<8} "
              f"{exp['latency_s']:>5.2f}s | " + ", ".join(k for k, v in c.items() if not v))
        if exp["source"] == "template":
            print(f"        fallback reason: {exp['error']}")
        if exp["source"] == "groq":
            time.sleep(1.0)          # stay well under the free-tier rate limit

    live = [r for r in rows if r["exp"]["source"] in ("groq", "cache")]
    summary = {k: float(np.mean([r["checks"][k] for r in rows])) for k in rows[0]["checks"]}
    lat = [r["exp"]["latency_s"] for r in rows if r["exp"]["source"] == "groq"]
    summary |= {"alerts": len(rows), "answered_by_llm": len(live),
                "fallbacks": len(rows) - len(live),
                "median_latency_s": float(np.median(lat)) if lat else None,
                "model": next((r["exp"]["model"] for r in live if r["exp"].get("model")), None)}
    print("\n=== LLM analyst quality checks ===")
    for k, v in summary.items():
        print(f"  {k:<22} {v:.0%}" if isinstance(v, float) and k not in ("median_latency_s",)
              else f"  {k:<22} {v}")

    C.RESULTS_DIR.mkdir(parents=True, exist_ok=True)
    (C.RESULTS_DIR / "llm_eval.json").write_text(json.dumps(
        {"summary": summary,
         "items": [{"alert": {k: v for k, v in r["alert"].items()}, "explanation": r["exp"],
                    "checks": r["checks"]} for r in rows]}, indent=2, default=str))

    L = ["# AI alert analyst: evaluation", "",
         f"Model: {summary['model']} · {summary['answered_by_llm']} of {summary['alerts']} answered by "
         f"the LLM · median latency {summary['median_latency_s']} s", "",
         "| Check | Pass rate |", "|---|---|"]
    L += [f"| {k} | {summary[k]:.0%} |" for k in rows[0]["checks"]]
    L += ["", "Optional manual rating: fill in Accuracy and Usefulness (1–5) for each alert below.", "",
          "| # | Window | Type | Truth | Accuracy (1-5) | Usefulness (1-5) |", "|---|---|---|---|---|---|"]
    L += [f"| {i} | {r['alert']['window']} | {r['alert']['attack_type']} | "
          f"{r['alert']['ground_truth']} |  |  |" for i, r in enumerate(rows, 1)]
    for i, r in enumerate(rows, 1):
        a, e = r["alert"], r["exp"]
        L += ["", f"### {i}. Window {a['window']}: {a['severity']} {a['attack_type']} "
                  f"({a['mitre_technique']}), truth: {a['ground_truth']}",
              f"*Detected by {a['detected_by']}, confidence {a['classifier_confidence']:.0%}, "
              f"top features: " + ", ".join(f"{f['feature']} {f['times_normal_error']}x"
                                            for f in a["top_abnormal_features"]) + "*", "",
              f"**Summary:** {e['summary']}", "", f"**Why flagged:** {e['why_flagged']}", "",
              "**Remediation:**"] + [f"- {s}" for s in e["remediation"]]
        if e.get("caveat"):
            L += ["", f"**Caveat:** {e['caveat']}"]
        L += ["", f"_Source: {e['source']}"
              + (f" ({e['model']}, {e['latency_s']} s)" if e.get("model") else "")
              + ". Checks failed: " + (", ".join(k for k, v in r["checks"].items() if not v) or "none") + "_"]
    (C.REPORTS_DIR / "llm_eval.md").write_text("\n".join(L) + "\n")
    print(f"\nWrote {C.REPORTS_DIR / 'llm_eval.md'} and {C.RESULTS_DIR / 'llm_eval.json'}")


if __name__ == "__main__":
    main()
