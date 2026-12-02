"""Replay the demo scenario in the terminal (no dashboard needed).

Useful as a quick check and as a backup demo if Streamlit misbehaves.

Run:
  python -m src.replay                 # as fast as possible, prints a summary
  python -m src.replay --speed 50      # ~50 windows per second, prints alerts live
  python -m src.replay --mode ae_only  # autoencoder-only alerting, for comparison
"""
import argparse
import time

import pandas as pd

from src.live import LiveDetector, build_scenario, make_alert


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--speed", type=float, default=0, help="windows per second (0 = max)")
    ap.add_argument("--batch", type=int, default=25)
    ap.add_argument("--mode", choices=["hybrid", "ae_only"], default="hybrid")
    args = ap.parse_args()

    det = LiveDetector()
    stream = build_scenario()
    print(f"Scenario: {len(stream):,} windows in {stream['phase'].nunique()} phases. "
          f"Thresholds: review {det.th.review:.3f}, high {det.th.high:.3f}, "
          f"classifier {det.th.clf_high}")
    tier_col = "tier_hybrid" if args.mode == "hybrid" else "tier_ae_only"

    scored, alerts, phase = [], [], None
    t_start = time.time()
    for i in range(0, len(stream), args.batch):
        batch = stream.iloc[i:i + args.batch]
        if batch["phase"].iloc[0] != phase:
            phase = batch["phase"].iloc[0]
            print(f"\n--- {phase} ---")
        s = det.score(batch)
        scored.append(s)
        for _, r in s[s[tier_col] != ""].iterrows():
            a = make_alert(r, r[tier_col], len(alerts) + 1, det.th)
            alerts.append(a)
            if args.speed and a["tier"] == "High":
                feats = ", ".join(f"{f['feature']} {f['times_normal_error']}x"
                                  for f in a["top_abnormal_features"])
                print(f"  [#{a['alert_id']:>4}] {a['severity']:<8} {a['attack_type']:<10} "
                      f"({a['mitre_technique']}) via {a['detected_by']:<24} | {feats} "
                      f"| truth: {a['ground_truth']}")
        if args.speed:
            time.sleep(len(batch) / args.speed)

    s = pd.concat(scored, ignore_index=True)
    att = s["true_category"] != "Benign"
    flagged = s[tier_col] != ""
    high = s[tier_col] == "High"
    print(f"\n=== Summary ({args.mode}, {time.time() - t_start:.1f}s) ===")
    print(f"Windows: {len(s):,} ({att.sum():,} attack, {(~att).sum():,} normal)")
    print(f"Alerts: {high.sum():,} High, {(flagged & ~high).sum():,} Review")
    print(f"Attack windows alerted: {flagged[att].mean():.1%} (High only: {high[att].mean():.1%})")
    print(f"Normal windows alerted (false alarms): {flagged[~att].mean():.2%} "
          f"(High only: {high[~att].mean():.2%})")
    print("\nPer phase (share of attack windows alerted / normal windows falsely alerted):")
    g = s.assign(att=att, flagged=flagged)
    for ph, grp in g.groupby("phase", sort=False):
        a, n = grp[grp["att"]], grp[~grp["att"]]
        caught = f"{a['flagged'].mean():6.1%}" if len(a) else "   -  "
        print(f"  {ph:<36} attacks caught {caught} | false alarms {n['flagged'].mean():5.1%}")
    named = s[att & flagged]
    if len(named):
        ok = (named["alert_type"] == named["true_category"]).mean()
        print(f"\nAlerted attacks with the correct type: {ok:.1%}")


if __name__ == "__main__":
    main()
