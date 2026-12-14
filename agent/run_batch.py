"""Run several investigations and write one summary row per run.

Usage:
    python -I agent/run_batch.py --records 46064 16721 --models qwen2.5:3b --variants normal efficient \
        --trace-subdir eval --out artifacts/my_batch.csv [--repeats 3] [--warmup-record 34] \
        [--idle-after-out artifacts/idle_after_my_batch.csv]

Windows is kept awake while the batch runs. Energy is measured per run with CodeCarbon. Idle power is measured
before the batch (--idle-seconds) and, if --idle-after-out is given, after it with the model unloaded.
With no --records, only the idle measurements run.
Labels are read only after each run, to score it; the agent never sees them.
"""
import argparse
import csv
import ctypes
import datetime
import logging
import os
import sys
import time
import warnings
from pathlib import Path

import pandas as pd
from codecarbon import OfflineEmissionsTracker

sys.path.insert(0, str(Path(__file__).resolve().parent))
from harness import VARIANTS, all_claims, investigate, unload_models  # noqa: E402

ROOT = Path(__file__).resolve().parent.parent

logging.getLogger("codecarbon").setLevel(logging.ERROR)
warnings.filterwarnings("ignore", category=FutureWarning, module="codecarbon")
warnings.filterwarnings("ignore", message="The save_to_")


def keep_awake():
    # stop Windows sleeping until this process ends
    if os.name == "nt":
        ES_CONTINUOUS, ES_SYSTEM_REQUIRED = 0x80000000, 0x00000001
        ctypes.windll.kernel32.SetThreadExecutionState(ES_CONTINUOUS | ES_SYSTEM_REQUIRED)


def tracker():
    # whole machine (includes the Ollama runner); CPU from Windows EMI counters, RAM from CodeCarbon's model
    return OfflineEmissionsTracker(country_iso_code="IRL", tracking_mode="machine", measure_power_secs=1,
                                   save_to_file=False, log_level="error")


def idle_watts(seconds):
    t = tracker()
    t.start()
    time.sleep(seconds)
    t.stop()
    d = t.final_emissions_data
    watts = round(d.cpu_energy * 3.6e6 / d.duration, 2)
    print(f"idle CPU power: {watts} W over {seconds} s", flush=True)
    return watts


def measure_idle_after(seconds, repeats, out):
    """Append idle readings (model unloaded) to a CSV: timestamp, seconds, idle_cpu_W."""
    print(f"unloaded before idle measurement: {unload_models()}", flush=True)
    out = Path(out)
    new_file = not out.exists()
    with out.open("a", newline="") as f:
        w = csv.writer(f)
        if new_file:
            w.writerow(["timestamp", "seconds", "idle_cpu_W"])
        for _ in range(repeats):
            watts = idle_watts(seconds)
            w.writerow([datetime.datetime.now().isoformat(timespec="seconds"), seconds, watts])
            f.flush()


def summary_row(model, variant, warmup, rep, record, label, assessment, validation, totals, energy, path, disabled):
    true = label["attack_category"]
    return {"model": model, "variant": variant, "code_version": assessment["code_version"], "warmup": warmup,
            "repeat": rep, "record_id": record, "true_class": true, "true_type": label["attack_type"],
            "decision": assessment["decision"], "predicted_class": assessment["attack_class"],
            "status": assessment["status"], "stop_reason": assessment["stop_reason"],
            # compares attack_class only; results.py uses its own verdict rule instead
            "correct_class": assessment["attack_class"] == true,
            "correct_binary": (assessment["decision"] == "attack") == (true != "benign")
            if assessment["decision"] != "insufficient_evidence" else None,
            "valid": validation["valid"], "n_claims": len(all_claims(assessment)),
            "unsupported_claims": len(validation["unsupported_claims"]),
            "contradicted_claims": len(validation["contradicted_claims"]),
            "value_mismatch_warnings": len(validation["value_mismatches"]),
            "run_type": assessment["run_type"], "disabled_tools": " ".join(disabled),
            "agent_decision_raw": assessment["agent_decision_before_harness_rules"]["decision"],
            **totals, **energy, "trace": Path(path).relative_to(ROOT).as_posix()}


def run_batch(a):
    labels = pd.read_csv(ROOT / "artifacts/labels_eval.csv").set_index("row_id")
    idle_w = idle_watts(a.idle_seconds) if a.idle_seconds else None
    out = Path(a.out)
    new_file = not out.exists()
    with out.open("a", newline="") as f:
        writer = None
        for model in a.models:
            print(f"unloaded before {model}: {unload_models()}", flush=True)  # memory then covers this model only
            runs = [(0, a.warmup_record, True, a.variants[0])] if a.warmup_record is not None else []
            runs += [(rep + 1, record, False, v) for rep in range(a.repeats) for record in a.records for v in a.variants]
            for rep, record, warmup, variant in runs:
                t = tracker()
                t.start()
                assessment, validation, totals, path = investigate(
                    record, model=model, trace_subdir=a.trace_subdir, **VARIANTS[variant], disabled_tools=a.disable_tools)
                t.stop()
                d = t.final_emissions_data
                energy = {"cpu_energy_Wh": round(d.cpu_energy * 1000, 4),
                          "ram_energy_Wh_modelled": round(d.ram_energy * 1000, 4),
                          "cpu_energy_above_idle_Wh": round(d.cpu_energy * 1000 - (idle_w or 0) * d.duration / 3600, 4),
                          "idle_cpu_W": idle_w, "energy_duration_s": round(d.duration, 1)}
                row = summary_row(model, variant, warmup, rep, record, labels.loc[record], assessment, validation,
                                  totals, energy, path, a.disable_tools)
                if writer is None:
                    writer = csv.DictWriter(f, fieldnames=list(row))
                    if new_file:
                        writer.writeheader()
                writer.writerow(row)
                f.flush()
                print(f"{model:14} {variant:9} rec {record:>7} true {row['true_class']:10} -> {row['decision']:21} "
                      f"{row['predicted_class']:10} valid={row['valid']} {totals['wall_time_s']}s", flush=True)


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--records", type=int, nargs="*", default=[])
    ap.add_argument("--models", nargs="*", default=[])
    ap.add_argument("--repeats", type=int, default=1)
    ap.add_argument("--trace-subdir", default="dev")
    ap.add_argument("--out", help="batch CSV (one row per run); required with --records")
    ap.add_argument("--variants", nargs="+", default=["normal"], choices=list(VARIANTS),
                    help="harness setups; several are interleaved case by case")
    ap.add_argument("--disable-tools", nargs="*", default=[], help="diagnostic run: these tools fail")
    ap.add_argument("--idle-seconds", type=int, default=60, help="measure idle machine power first (0 = skip)")
    ap.add_argument("--warmup-record", type=int, help="run once per model first (loads the model); recorded with warmup=True")
    ap.add_argument("--idle-after-out", help="after the batch, unload the model and append idle readings to this CSV")
    ap.add_argument("--idle-after-seconds", type=int, default=120)
    ap.add_argument("--idle-after-repeats", type=int, default=3)
    a = ap.parse_args()
    if a.records and not (a.models and a.out):
        ap.error("--records needs --models and --out")

    keep_awake()
    if a.records:
        run_batch(a)
    if a.idle_after_out:
        measure_idle_after(a.idle_after_seconds, a.idle_after_repeats, a.idle_after_out)
