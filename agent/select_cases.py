"""Pick the fixed set of held-out TEST cases for the agent evaluation.

Rule (fixed before any evaluation run): random picks per attack type from ALL test
cases of that type (seed 42), plus extra "difficult" cases the detector got wrong. Writes artifacts/eval_cases.csv,
which only the evaluation script reads; the agent never sees it.
"""
from pathlib import Path

import pandas as pd

ROOT = Path(__file__).resolve().parent.parent
SEED = 42
# (attack_category, attack_type, how many random picks)
PLAN = [("benign", "benign", 5), ("benign", "background", 3),
        ("bruteforce", "ftp", 2), ("bruteforce", "ssh", 1),
        ("dos", "syn", 2), ("dos", "tcp_ack", 1), ("dos", "udp", 1), ("dos", "slowloris", 1),
        ("probe", "os_fingerprinting", 2), ("probe", "portscan_tcp", 2), ("probe", "portscan_udp", 1)]
# difficult cases: detector mistakes, at most this many per class
N_WRONG = {"benign": 1, "bruteforce": 1, "dos": 1, "probe": 3}

labels = pd.read_csv(ROOT / "artifacts/labels_eval.csv")
preds = pd.read_csv(ROOT / "artifacts/predictions_val_test.csv")
test = labels[labels["split"] == "test"].merge(preds[["row_id", "predicted", "uncertain"]], on="row_id")
test["detector_wrong"] = test["predicted"] != test["attack_category"]

picked = []
for cat, typ, n in PLAN:
    pool = test[(test["attack_category"] == cat) & (test["attack_type"] == typ)]
    picked.append(pool.sample(n, random_state=SEED).assign(reason=f"random {typ}"))
for cat, n in N_WRONG.items():
    already = pd.concat(picked)["row_id"]
    pool = test[(test["attack_category"] == cat) & test["detector_wrong"] & ~test["row_id"].isin(already)]
    picked.append(pool.sample(min(n, len(pool)), random_state=SEED).assign(reason="difficult: detector wrong"))

cases = pd.concat(picked)[["row_id", "reason"]].reset_index(drop=True)
cases.to_csv(ROOT / "artifacts/eval_cases.csv", index=False)
summary = cases.merge(test, on=["row_id"])
print(summary.groupby(["attack_category", "reason"]).size().to_string())
print("detector wrong among random picks:", int(summary[summary.reason.str.startswith("random")].detector_wrong.sum()))
print(len(cases), "cases:", " ".join(map(str, cases["row_id"])))
