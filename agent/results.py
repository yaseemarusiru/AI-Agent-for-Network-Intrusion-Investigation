"""Turn batch CSVs into the report's result tables.

Usage: python -I agent/results.py --runs artifacts/eval_test_v1.csv --idle artifacts/idle_after_eval_test_v1.csv
       [--reruns artifacts/eval_test_v1_reruns.csv] [--diag artifacts/diag_tool_failure_v1.csv] [--out artifacts/results_tables.md]

Verdict rule (do not use the CSV's correct_class, which compares attack_class only):
  correct      = decision benign and true class benign, or decision attack and predicted class == true class
  wrong_type   = decision attack, true class is an attack, but the class is wrong
  wrong        = any other completed benign/attack decision
  insufficient = decision insufficient_evidence on a completed run
  incomplete   = the run did not complete (e.g. LLM error)
"""
import argparse
from pathlib import Path

import pandas as pd

ROOT = Path(__file__).resolve().parent.parent
ap = argparse.ArgumentParser()
ap.add_argument("--runs", default="artifacts/eval_test_v1.csv")
ap.add_argument("--idle", default="artifacts/idle_after_eval_test_v1.csv")
ap.add_argument("--reruns", default=None)
ap.add_argument("--diag", default=None)
ap.add_argument("--repeats", default=None, help="batch CSV with several repeats per case")
ap.add_argument("--cases", default="artifacts/eval_cases.csv")
ap.add_argument("--out", default="artifacts/results_tables.md")
a = ap.parse_args()


def verdict(r):
    if r.status != "complete":
        return "incomplete"
    if r.decision == "insufficient_evidence":
        return "insufficient"
    if r.decision == "benign":
        return "correct" if r.true_class == "benign" else "wrong"
    if r.predicted_class == r.true_class:
        return "correct"
    return "wrong_type" if r.true_class != "benign" else "wrong"


def load(path):
    d = pd.read_csv(ROOT / path)
    d = d[~d.warmup].copy()
    d["verdict"] = d.apply(verdict, axis=1)
    return d


def md(df):
    # plain markdown table without the optional tabulate dependency
    df = df.reset_index()
    rows = [[str(c) for c in df.columns]] + [[str(v) for v in r] for r in df.itertuples(index=False)]
    lines = ["| " + " | ".join(r) + " |" for r in rows]
    lines.insert(1, "|" + "---|" * len(df.columns))
    return "\n".join(lines) + "\n"


runs = load(a.runs)
cases = pd.read_csv(ROOT / a.cases)
hard = set(cases[cases.reason.str.startswith("difficult")].row_id)
runs["case_group"] = runs.record_id.map(lambda r: "difficult (detector wrong)" if r in hard else "random")
idle = pd.read_csv(ROOT / a.idle).idle_cpu_W
idle_w = idle.mean()
runs["cpu_above_idle_after_Wh"] = runs.cpu_energy_Wh - idle_w * runs.energy_duration_s / 3600
order = ["correct", "wrong", "wrong_type", "insufficient", "incomplete"]

out = [f"# Results from `{a.runs}`\n",
       f"Code version(s): {', '.join(runs.code_version.unique())}. Runs (excluding warm-up): {len(runs)}.\n",
       f"Idle CPU power: {runs.idle_cpu_W.iloc[0]} W at batch start; after batch {', '.join(map(str, idle))} W "
       f"(mean {idle_w:.2f} W).\n"]

out.append("## Verdicts per setup\n")
out.append(md(pd.crosstab(runs.variant, runs.verdict).reindex(columns=order, fill_value=0)))
out.append("## Verdicts per setup and case group\n")
out.append(md(pd.crosstab([runs.case_group, runs.variant], runs.verdict).reindex(columns=order, fill_value=0)))
out.append("## Validator result vs verdict (validity is not correctness)\n")
out.append(md(pd.crosstab([runs.variant, runs.verdict], runs.valid.map({True: "passed", False: "failed"}))))

preds = pd.read_csv(ROOT / "artifacts/predictions_val_test.csv").set_index("row_id").predicted
cases["detector"] = cases.row_id.map(preds)
cases["true_class"] = cases.row_id.map(runs.drop_duplicates("record_id").set_index("record_id").true_class)
cases["case_group"] = cases.row_id.map(lambda r: "difficult (detector wrong)" if r in hard else "random")
out.append("## Detector alone vs agent (per case, correct answers)\n")
det = cases.groupby("case_group").apply(lambda g: pd.Series(
    {"cases": len(g), "detector_correct": int((g.detector == g.true_class).sum()),
     **{f"agent_{v}_correct": int(((runs.variant == v) & (runs.verdict == "correct") & runs.record_id.isin(g.row_id)).sum())
        for v in sorted(runs.variant.unique())}}), include_groups=False)
out.append(md(det))

# paired: only cases that completed in every setup, so the means compare the same cases
done = runs[runs.status == "complete"]
paired_ids = set.intersection(*(set(g.record_id) for _, g in done.groupby("variant")))
comp = done[done.record_id.isin(paired_ids)]
eff = comp.groupby("variant").agg(
    runs=("record_id", "size"),
    time_s=("wall_time_s", "mean"),
    llm_calls=("llm_calls", "mean"),
    tool_calls=("tool_calls", "mean"),
    refused_calls=("budget_refused_calls", "mean"),
    prompt_tokens_summed=("prompt_tokens", "mean"),
    output_tokens=("output_tokens", "mean"),
    final_output_tokens_max=("final_output_tokens", "max"),
    cpu_energy_total_Wh=("cpu_energy_Wh", "mean"),
    cpu_above_start_idle_Wh=("cpu_energy_above_idle_Wh", "mean"),
    cpu_above_after_idle_Wh=("cpu_above_idle_after_Wh", "mean"),
    ram_energy_modelled_Wh=("ram_energy_Wh_modelled", "mean"),
    model_size_mb=("ollama_model_size_mb", "max"),
    harness_mb=("harness_memory_mb", "max"),
).T
out.append(f"## Efficiency, mean per run over the {len(paired_ids)} cases completed by every setup (paired)\n")
out.append("Prompt tokens are summed over all LLM calls of a run (Ollama's prefix cache means fewer were computed). "
           "Model size is Ollama's /api/ps size; peak process RSS drifts upward and is not reported as model memory.\n\n")
out.append(md(eff.round(3)))
if {"normal", "efficient"} <= set(eff.columns):
    out.append("Efficient vs normal: " + ", ".join(
        f"{k} {100 * (eff.loc[k, 'efficient'] / eff.loc[k, 'normal'] - 1):+.0f}%"
        for k in ("time_s", "tool_calls", "prompt_tokens_summed", "cpu_energy_total_Wh")) + "\n")
    # per-case ratio efficient/normal, and a paired test (same cases in both setups)
    from scipy.stats import wilcoxon
    for col in ("wall_time_s", "cpu_energy_Wh"):
        pair = comp.pivot_table(index="record_id", columns="variant", values=col)
        ratio = pair["efficient"] / pair["normal"]
        p_value = wilcoxon(pair["efficient"], pair["normal"]).pvalue
        out.append(f"{col}: efficient lower in {(ratio < 1).sum()}/{len(ratio)} cases, median ratio {ratio.median():.2f} "
                   f"(middle half {ratio.quantile(.25):.2f}-{ratio.quantile(.75):.2f}), Wilcoxon signed-rank p = {p_value:.4f}\n")

if a.reruns:
    rr = load(a.reruns)
    both = runs.merge(rr, on=["variant", "record_id"], suffixes=("_first", "_rerun"))
    out.append("\n## Reruns (same code, same settings)\n")
    out.append(md(both[["variant", "record_id", "verdict_first", "verdict_rerun", "stop_reason_first", "stop_reason_rerun",
                        "wall_time_s_first", "wall_time_s_rerun", "cpu_energy_Wh_first", "cpu_energy_Wh_rerun"]]
                  .set_index(["variant", "record_id"])))

if a.diag:
    dg = load(a.diag)
    out.append("\n## Tool-failure diagnostic\n")
    out.append(md(dg[["disabled_tools", "variant", "record_id", "true_class", "status", "stop_reason", "agent_decision_raw",
                      "decision", "predicted_class", "valid", "llm_calls", "tool_calls", "failed_tool_calls"]]
                  .set_index(["disabled_tools", "record_id"])))

if a.repeats:
    rp = load(a.repeats)
    out.append("\n## Repeated runs (same case, same setup)\n")
    out.append("cv = standard deviation / mean.\n\n")
    spread = rp.groupby(["record_id", "variant"]).agg(
        runs=("repeat", "size"), verdicts=("verdict", lambda v: ", ".join(sorted(set(v)))),
        valid=("valid", "sum"), time_mean_s=("wall_time_s", "mean"), time_min_s=("wall_time_s", "min"),
        time_max_s=("wall_time_s", "max"), time_cv=("wall_time_s", lambda v: v.std() / v.mean()),
        energy_mean_Wh=("cpu_energy_Wh", "mean"), energy_cv=("cpu_energy_Wh", lambda v: v.std() / v.mean()),
        prompt_tokens_min=("prompt_tokens", "min"), prompt_tokens_max=("prompt_tokens", "max"))
    out.append(md(spread.round(3)))
    out.append(md(rp.pivot_table(index=["record_id", "variant"], columns="repeat", values="wall_time_s").round(1)))

text = "\n".join(out)
(ROOT / a.out).write_text(text, encoding="utf-8")
print(text)
