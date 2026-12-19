# AI Agent for Network Intrusion Investigation

A local, open-model AI agent that investigates one network connection at a time. It calls four tools
(inspect traffic, run the intrusion detector, explain the prediction with SHAP, search a small security
knowledge base), records every call in a JSONL trace, and writes an evidence-cited assessment that a
validator checks. No proprietary model is part of the system: the language models run locally with Ollama.

## Results

Model: Qwen2.5 3B (chosen on validation cases over Qwen2.5 1.5B/0.5B and Llama 3.2 3B). Two setups of the same model:
**normal** (the agent may call explain_prediction and retrieve_knowledge up to the default budgets) and
**efficient** (at most one call each and the prompt says so). 27 held-out test cases (21 random, 6 where the
detector is wrong), each run once per setup.

| | Normal | Efficient |
|---|---|---|
| Correct / wrong / insufficient evidence / incomplete | 17 / 9 / 0 / 1 | 14 / 8 / 4 / 1 |
| Passed the validator | 18 | 18 |
| Time per run (mean, 25 cases both completed) | 338 s | 285 s |
| Tool calls per run | 7.2 | 4.3 |
| CPU energy per run (total, machine-wide) | 0.96 Wh | 0.81 Wh |
| Model memory (Ollama) | 2.4 GB | 2.4 GB |

The detector alone was right on all 21 random cases. The agent overruled it on some probe cases.
Passing the validator means the answer is well-formed and cites existing evidence, not that it is correct.

## Contents

| Path | Content |
|---|---|
| `notebooks/01_data_exploration.ipynb` | Exploring the dataset and choosing the classes |
| `notebooks/02_prepare_data.ipynb` | Cleaning: 4 classes, duplicates, relabelling background traffic |
| `notebooks/03_split_train_evaluate.ipynb` | Grouped split, cross-validation, detector training and test evaluation |
| `agent/tools.py` | The four tools |
| `agent/harness.py` | Agent loop, budgets, JSONL trace, evidence IDs, final assessment, validator, rerun |
| `agent/report_md.py` | Readable incident report from an assessment |
| `agent/run_batch.py` | Runs many investigations, with energy measurement (CodeCarbon) and idle-power baselines |
| `agent/select_cases.py` | Picks the fixed set of held-out evaluation cases |
| `agent/results.py` | Turns batch CSVs into the result tables (`artifacts/results_tables.md`) |
| `docs/tuning_log.md` | Every change made while developing on validation cases and why |
| `docs/manual_audit.md` | Manual audit of four investigations (benign, attack, two difficult) |
| `docs/manual_audit_worksheet.md` | Every audited claim beside the evidence it cites with its mark |
| `knowledge/passages.jsonl` | The knowledge base (verbatim excerpts with sources) |
| `artifacts/dev/` | Development batches on validation records: model choice, harness tuning, setup comparison |
| `artifacts/detector_rf.joblib`, `artifacts/detector_config.json` | **The trained detector model** (Random Forest) and its settings (input features, uncertainty threshold) |
| `artifacts/` (other files) | Benign reference statistics, investigation records (no labels), predictions, labels for evaluation, evaluation results and energy logs |
| `traces/eval/` | Traces, assessments and incident reports of the evaluation runs |
| `traces/diagnostic/` | Tool-failure diagnostic runs (one tool made unavailable) |
| `traces/dev/` | Development traces: model choice and harness tuning on validation records (8949, 37574, 29, 30, 10850, 10864, 34).  |
| `sample_investigation/` | sample investigation (test case 16721, a SYN flood, normal setup): incident report, final assessment and trace with the same ID |
| `tests/test_validator.py` | Test of the validator's claim check |

## Setup (Windows, tested on Intel Core Ultra 7 255U, 32 GB RAM, CPU only)

1. Python 3.12, then:
   ```
   python -m venv .venv
   .venv\Scripts\python.exe -m pip install -r requirements.txt
   ```
2. Install [Ollama](https://ollama.com) (tested with 0.40.22) and pull the models:
   ```
   ollama pull qwen2.5:3b
   ollama pull qwen2.5:1.5b
   ollama pull qwen2.5:0.5b
   ollama pull llama3.2:3b
   ```

## Running an investigation

The repo already contains everything the tools need (`artifacts/`), so no dataset download is required to run the agent.

```
# one investigation (trace, assessment and incident report go to traces/demo/)
.venv\Scripts\python.exe agent\harness.py --record 17361 --model qwen2.5:3b --trace-subdir demo

# rerun the sample investigation with the settings stored in its trace
# (the new trace gets a new timestamp and goes to the original run's folder, traces/eval/)
.venv\Scripts\python.exe agent\harness.py --rerun sample_investigation\rec16721-qwen2-5-3b-20261213-211751.jsonl

# validate a trace again (this appends a validation line to the trace, so check a copy)
mkdir traces\demo
copy sample_investigation\rec16721-qwen2-5-3b-20261213-211751.jsonl traces\demo\
.venv\Scripts\python.exe agent\harness.py --validate traces\demo\rec16721-qwen2-5-3b-20261213-211751.jsonl

# the efficient setup on one case (harness.py --record runs the normal setup)
.venv\Scripts\python.exe -I agent\run_batch.py --records 17361 --models qwen2.5:3b --variants efficient --trace-subdir demo --out artifacts\my_run.csv
```

### Reproducing the evaluation

The result tables come from the committed batch files:

```
.venv\Scripts\python.exe -I agent\results.py --runs artifacts\eval_test_v1.csv --idle artifacts\idle_after_eval_test_v1.csv --reruns artifacts\eval_test_v1_reruns.csv --diag artifacts\diag_tool_failure_v1.csv --repeats artifacts\eval_repeats_v1.csv
```

To run the batches again, use the commands below. They are the commands that made the committed files, with new
output names, because `run_batch.py` appends to an existing CSV.

```
# the test batch: 27 cases, both setups interleaved, one warm-up run on a validation record (not counted),
# then idle power with the model unloaded (the energy baseline)
.venv\Scripts\python.exe -I agent\run_batch.py --records 46064 57461 38306 73498 83068 12394 14620 11811 484 7849 6073 16721 11058 30182 11644 30684 9786 10759 10447 9738 8965 42863 5625 36621 9668 10487 9127 --models qwen2.5:3b --variants normal efficient --trace-subdir repro --out artifacts\repro_eval_test.csv --idle-seconds 60 --warmup-record 34 --idle-after-out artifacts\repro_idle_after_eval_test.csv

# tool-failure diagnostic: the named tool(s) fail as "unavailable" (also run with retrieve_knowledge, and with run_detector explain_prediction)
.venv\Scripts\python.exe -I agent\run_batch.py --records 46064 7849 16721 8965 --models qwen2.5:3b --variants normal --disable-tools run_detector --trace-subdir repro --out artifacts\repro_diag_tool_failure.csv --warmup-record 34

# repeats: 3 cases x 3 runs x both setups
.venv\Scripts\python.exe -I agent\run_batch.py --records 46064 16721 8965 --models qwen2.5:3b --variants normal efficient --repeats 3 --trace-subdir repro --out artifacts\repro_eval_repeats.csv --idle-seconds 60 --warmup-record 34 --idle-after-out artifacts\repro_idle_after_eval_repeats.csv

# result tables for the new test batch
.venv\Scripts\python.exe -I agent\results.py --runs artifacts\repro_eval_test.csv --idle artifacts\repro_idle_after_eval_test.csv --out artifacts\repro_results_tables.md
```

Energy is measured with CodeCarbon for the whole machine (CPU from Windows energy counters, RAM modelled), so
close other programs while a batch runs. With temperature 0 and a fixed seed, reruns gave the same decisions but
time and energy varied by a few percent.

## Reproducing the detector

1. Download `Network_Dataset.csv` from the dataset (link below, Kaggle version 4) into `data/`.
2. Run notebooks 01, 02 and 03 in order. Notebook 03 writes the detector and the files in `artifacts/`.

## Models

| Model | Download | Licence as at 2026.12.14 | Size |
|---|---|---|---|
| Qwen2.5 3B Instruct | [Ollama `qwen2.5:3b`](https://ollama.com/library/qwen2.5) | [Qwen Research License Agreement](https://huggingface.co/Qwen/Qwen2.5-3B-Instruct/blob/main/LICENSE): research and evaluation (non-commercial) use only | 1.9 GB |
| Qwen2.5 1.5B Instruct | [Ollama `qwen2.5:1.5b`](https://ollama.com/library/qwen2.5) | [Apache 2.0](https://huggingface.co/Qwen/Qwen2.5-1.5B-Instruct/blob/main/LICENSE) | 1.0 GB |
| Qwen2.5 0.5B Instruct | [Ollama `qwen2.5:0.5b`](https://ollama.com/library/qwen2.5) | [Apache 2.0](https://huggingface.co/Qwen/Qwen2.5-0.5B-Instruct/blob/main/LICENSE) | 0.4 GB |
| Llama 3.2 3B Instruct | [Ollama `llama3.2:3b`](https://ollama.com/library/llama3.2) | [Llama 3.2 Community License](https://github.com/meta-llama/llama-models/blob/main/models/llama3_2/LICENSE) and its [Acceptable Use Policy](https://www.llama.com/llama3_2/use-policy) | 2.0 GB |

Generation settings: temperature 0, seed 42, context 8192 tokens, max 1024 output tokens per call.
The model weights are not in this repo. Ollama downloads them and none of the models were fine-tuned.

## Data and knowledge sources

- **Dataset:** NetsLab-5GORAN-IDD, Kaggle version 4 (updated 2025-08-13), CC BY 4.0:
  https://www.kaggle.com/datasets/netslabdemo/netslab-5g-oran-idd.
  Described in F. A. Zadeh, A. Civciss, V. Ravihansa, C. Sandeepa, M. Liyanage, "Descriptor: 5G Open Radio Access
  Network Multi-Modal Intrusion Detection Dataset (NetsLab-5GORAN-IDD)", IEEE Data Descriptions, vol. 2, pp. 348-357, 2025,
  doi:10.1109/IEEEDATA.2025.3614167. Kaggle DOI: 10.34740/kaggle/ds/7416931.
  `artifacts/investigation_records.csv` is derived from it (validation and test rows, labels removed).
- **Knowledge base** (accessed 2026-12-13): short verbatim excerpts from MITRE ATT&CK techniques T1046, T1498,
  T1498.001, T1499, T1499.002, T1110 and T1110.001 (reproduced with attribution), the Zeek `conn.log` documentation
  (BSD licence) and one sentence from Fard, Komarov and Wunder, arXiv:2606.22450. Each passage stores its URL,
  page version and access date.
