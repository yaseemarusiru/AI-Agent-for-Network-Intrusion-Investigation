"""Run several investigations and write one summary row per run.

Usage:
    python agent/run_batch.py --records 29 30 10850 8949 --models qwen2.5:3b qwen2.5:1.5b \
        --trace-subdir dev --out artifacts/batch_dev.csv [--repeats 1]
Labels are read only here, after each run, to score the decision; the agent never sees them.
"""
import argparse
import csv
import sys
from pathlib import Path

import logging
import warnings
import time

import pandas as pd
from codecarbon import OfflineEmissionsTracker

sys.path.insert(0, str(Path(__file__).resolve().parent))
from harness import VARIANTS, all_claims, investigate, unload_models  # noqa: E402

ROOT = Path(__file__).resolve().parent.parent

ap = argparse.ArgumentParser()
ap.add_argument("--records", type=int, nargs="+", required=True)
ap.add_argument("--models", nargs="+", required=True)
ap.add_argument("--repeats", type=int, default=1)
ap.add_argument("--trace-subdir", default="dev")
ap.add_argument("--out", required=True)
ap.add_argument("--variants", nargs="+", default=["normal"], choices=list(VARIANTS),
                help="harness setups; several are interleaved case by case")
ap.add_argument("--disable-tools", nargs="*", default=[], help="diagnostic run: these tools fail")
ap.add_argument("--idle-seconds", type=int, default=60, help="measure idle machine power first (0 = skip)")
ap.add_argument("--warmup-record", type=int, help="run once per model first (loads the model); recorded with warmup=True")
a = ap.parse_args()

labels = pd.read_csv(ROOT / "artifacts/labels_eval.csv").set_index("row_id")
logging.getLogger("codecarbon").setLevel(logging.ERROR)
warnings.filterwarnings("ignore", category=FutureWarning, module="codecarbon")
warnings.filterwarnings("ignore", message="The save_to_")


def tracker():
    # whole machine (includes the Ollama runner); CPU from Windows EMI counters, RAM from CodeCarbon's model
    return OfflineEmissionsTracker(country_iso_code="IRL", tracking_mode="machine", measure_power_secs=1,
                                   save_to_file=False, log_level="error")


idle_w = None
if a.idle_seconds:
    t = tracker()
    t.start()
    time.sleep(a.idle_seconds)
    t.stop()
    d = t.final_emissions_data
    idle_w = round(d.cpu_energy * 3.6e6 / d.duration, 2)
    print(f"idle CPU power: {idle_w} W over {a.idle_seconds} s", flush=True)
out = Path(a.out)
new_file = not out.exists()
with out.open("a", newline="") as f:
    w = None
    for model in a.models:
        print(f"unloaded before {model}: {unload_models()}", flush=True)  # memory then covers this model only
        runs = ([(0, a.warmup_record, True, a.variants[0])] if a.warmup_record is not None else []) + \
               [(rep + 1, record, False, v) for rep in range(a.repeats) for record in a.records for v in a.variants]
        for rep, record, warmup, variant in runs:
            t = tracker()
            t.start()
            assessment, validation, totals, path = investigate(record, model=model, trace_subdir=a.trace_subdir, **VARIANTS[variant],
                                                               disabled_tools=a.disable_tools)
            t.stop()
            d = t.final_emissions_data
            energy = {"cpu_energy_Wh": round(d.cpu_energy * 1000, 4), "ram_energy_Wh_modelled": round(d.ram_energy * 1000, 4),
                      "cpu_energy_above_idle_Wh": round(d.cpu_energy * 1000 - (idle_w or 0) * d.duration / 3600, 4),
                      "idle_cpu_W": idle_w, "energy_duration_s": round(d.duration, 1)}
            true = labels.loc[record, "attack_category"]
            row = {"model": model, "variant": variant, "code_version": assessment["code_version"], "warmup": warmup, "repeat": rep, "record_id": record, "true_class": true,
                   "true_type": labels.loc[record, "attack_type"], "decision": assessment["decision"],
                   "predicted_class": assessment["attack_class"], "status": assessment["status"],
                   "stop_reason": assessment["stop_reason"],
                   "correct_class": assessment["attack_class"] == true,
                   "correct_binary": (assessment["decision"] == "attack") == (true != "benign")
                   if assessment["decision"] != "insufficient_evidence" else None,
                   "valid": validation["valid"], "n_claims": len(all_claims(assessment)),
                   "unsupported_claims": len(validation["unsupported_claims"]),
                   "contradicted_claims": len(validation["contradicted_claims"]),
                   "value_mismatch_warnings": len(validation["value_mismatches"]),
                   "run_type": assessment["run_type"], "disabled_tools": " ".join(a.disable_tools),
                   "agent_decision_raw": assessment["agent_decision_before_harness_rules"]["decision"],
                   **totals, **energy, "trace": Path(path).relative_to(ROOT).as_posix()}
            if w is None:
                w = csv.DictWriter(f, fieldnames=list(row))
                if new_file:
                    w.writeheader()
            w.writerow(row)
            f.flush()
            print(f"{model:14} {variant:9} rec {record:>7} true {true:10} -> {assessment['decision']:21} "
                  f"{assessment['attack_class']:10} valid={validation['valid']} {totals['wall_time_s']}s", flush=True)
