# How the code works

This guide explains what every code file does, how the files connect, and walks through the agent
(`agent/harness.py`) and its tools (`agent/tools.py`) step by step.

`harness.py`, `tools.py`, `knowledge/passages.jsonl` and `artifacts/detector_config.json` are the code that produced
the results. Their fingerprint (`code_version`, `1945c3cfd41e`) is stored in every trace, so they are not changed after
the test runs; this guide explains them instead.

## 1. The big picture

```mermaid
flowchart TD
    subgraph "Part 1: detector (notebooks, run once)"
        N1[01_data_exploration.ipynb] --> N2[02_prepare_data.ipynb] --> N3[03_split_train_evaluate.ipynb]
    end
    N3 -->|writes| A[(artifacts/<br>detector_rf.joblib, detector_config.json,<br>investigation_records.csv, benign reference files,<br>labels_eval.csv, predictions_val_test.csv)]
    SC[agent/select_cases.py] -->|reads labels, writes| EC[(artifacts/eval_cases.csv)]

    subgraph "Part 2-3: the agent"
        K[(knowledge/passages.jsonl)] --> T[agent/tools.py<br>4 tools]
        A --> T
        T --> H[agent/harness.py<br>loop, budgets, trace, validator]
        R[agent/report_md.py] --> H
        O[(Ollama + qwen2.5:3b)] <--> H
    end
    H -->|writes| TR[(traces/eval/*.jsonl<br>*.assessment.json, *.report.md)]

    subgraph "Part 4: evaluation"
        EC --> B[agent/run_batch.py<br>many cases + energy]
        B -->|calls investigate| H
        B -->|writes| CSV[(artifacts/eval_test_v1.csv<br>one row per run)]
        CSV --> RS[agent/results.py] -->|writes| RT[(artifacts/results_tables.md)]
        RT --> N4[notebooks/04_agent_results.ipynb]
        RT --> REP[report/report.tex]
    end
```

In words:

1. **Notebooks 01-03** clean the data and train the detector. Notebook 03 saves the detector and the files the
   tools need in `artifacts/`.
2. **`tools.py`** loads those files and offers four tools.
3. **`harness.py`** is the agent: it sends the conversation to the model (through Ollama), runs the tools the model
   asks for, writes everything to a trace, gets the final answer, and checks it.
4. **`run_batch.py`** runs the agent on many cases, measures time and energy, and writes one CSV row per run.
5. **`results.py`** turns that CSV into the tables used in the report and notebook 04.

## 2. Every code file

| File | Used for | Reads | Writes |
|---|---|---|---|
| `agent/tools.py` | The 4 tools | `artifacts/` detector files, `knowledge/passages.jsonl` | nothing |
| `agent/harness.py` | The agent: one investigation | uses `tools.py`, `report_md.py`, Ollama | `traces/<folder>/<id>.jsonl`, `.assessment.json`, `.report.md` |
| `agent/report_md.py` | Turns an assessment into a readable incident report | (called by harness) | (returns text) |
| `agent/run_batch.py` | Runs many investigations, measures energy | `harness.py`, CodeCarbon, `labels_eval.csv` (to score each run after it finishes) | a results CSV in `artifacts/` |
| `agent/results.py` | Result tables | results CSVs, `eval_cases.csv`, `predictions_val_test.csv` | `artifacts/results_tables.md` |
| `agent/select_cases.py` | Picked the 27 test cases (run once) | `labels_eval.csv`, `predictions_val_test.csv` | `artifacts/eval_cases.csv` |
| `agent/keep_awake.py` | Stops Windows sleeping during a long batch | - | - |
| `agent/measure_idle.py` | Measures idle power (energy baseline) | CodeCarbon | `artifacts/idle_after_*.csv` |
| `agent/smoke_test_tools.py` | Early test: can each model call tools at all? (development only) | Ollama | `artifacts/smoke_test_tools*.json` |
| `tests/test_validator.py` | Tests two validator helpers | `harness.py` | prints OK/FAIL |

**Labels never reach the agent.** `investigation_records.csv` has no label columns. Labels are in
`labels_eval.csv`, which only `run_batch.py`, `results.py` and `select_cases.py` read, after or outside the investigation.

## 3. `harness.py` step by step

Line numbers are approximate.

### Settings (lines 25-42)
- `OLLAMA`: the address of the local model server.
- `DEFAULTS`: every setting of a run: model, temperature 0, seed 42, context 8192, max 1024 output tokens,
  and the budgets (10 tool calls, 12 LLM calls, 60,000 tokens, 600 s, 2 reminders, 2 knowledge searches,
  2 explanations).
- `VARIANTS`: the two setups. `normal` uses the defaults; `efficient` allows 1 explanation and 1 search.
- `REQUIRED_TOOLS`: the four tools a complete investigation must use.

### What the model is told (lines 44-118)
- `TOOL_SPECS`: the description of each tool that the model sees (name, what it does, its arguments).
- `SYSTEM_PROMPT`: the instructions at the start: use the tools, cite evidence IDs, say "insufficient_evidence"
  if the evidence is not enough.
- `FINAL_PROMPT`: the rules for the final answer.
- `ASSESSMENT_SCHEMA`: the exact JSON shape of the final answer. Ollama forces the model to follow it.
- `CLAIM_SECTIONS`: which tool each section must cite (observed behaviour = inspect_traffic, model evidence =
  explain_prediction, security interpretation = retrieve_knowledge).

### Small helpers (lines 123-212)
- `code_version()`: the fingerprint of the four files above.
- `Trace`: writes one JSON line per event to the trace file.
- `chat()`: sends the conversation to Ollama and returns the reply.
- `unload_models()`, `ollama_model_size_mb()`, `ollama_memory_mb()`: memory readings and unloading models.

### `investigate(record_id)`: one investigation (lines 215-413)
1. **Start**: make an ID like `rec10447-qwen2-5-3b-20261213-222935`, open the trace, log the settings, code version
   and a rerun command.
2. **Phase 1: tools** (the `while True` loop):
   - Stop if a budget is used up.
   - Send the conversation to the model.
   - If the model asks for no tool but a required tool is still missing, add a reminder ("call retrieve_knowledge
     now ...") and go round again. A reminder only counts if no new tool succeeded since the last one.
   - For each tool call: check the budgets, run the tool, give every item it returns an evidence ID (E1, E2, ...),
     log the call, and add the result to the conversation.
3. **Phase 2: final answer**: ask for the JSON assessment. If it is cut off or not valid JSON, ask once more for a
   shorter one. If a required tool never succeeded, the harness changes the decision to "insufficient_evidence".
4. **Finish**: copy the detector's output into the assessment, run the validator, log totals (time, tokens, memory),
   and save the assessment and the incident report next to the trace.

### The validator (lines 416-544)
`validate_trace(path)` reads a trace and checks the final answer:

| Check | Meaning |
|---|---|
| `has_final_assessment` | there is a final answer |
| `required_tools_succeeded` | all four tools worked at least once |
| `all_cited_ids_exist` | every cited evidence ID was really returned by a tool |
| `every_finding_supported` | every claim cites at least one real (non-project-note) evidence item |
| `no_contradicted_claims` | no claim says "above/below/within normal" against what inspect_traffic said |
| `has_findings` | there are claims (or the answer is insufficient_evidence) |
| `sections_cite_right_tool` | each section cites its own tool |
| `severity_consistent` | e.g. benign is not "high" severity |
| `decision_matches_class` | attack goes with an attack class, benign with "benign" |

It also gives two warnings that do not make a run invalid: stated values that differ from the record, and whether
the detector's predicted class was ever explained. `value_mismatches()` and `claimed_position()` are the text
checks it uses (tested in `tests/test_validator.py`).

Note: `validate_trace` adds its result as a new line at the end of the trace. So `harness.py --validate` on a
trace adds a line; notebook 04 validates a copy instead.

### Command line (`main`, lines 547-575)
- `--record 17361`: run a new investigation (normal setup).
- `--rerun <trace>`: run again with the record and settings stored in a trace (warns if the code version differs).
- `--validate <trace>`: run the validator on a saved trace.

## 4. `tools.py` step by step

At start-up it loads the detector, the benign reference statistics, the investigation records (no labels) and the
knowledge passages. Every tool returns `{"items": [...]}`; the harness then gives each item an evidence ID.

| Tool | What it returns |
|---|---|
| `inspect_traffic(record_id)` | the record's fields; for each number whether it is below, within or above the benign 25-75% range; for each text field how common that value is in benign training traffic |
| `run_detector(record_id)` | predicted class, the four class scores, and `uncertain` (top score below 0.5). For a single refused SYN it adds a project caveat: such a connection can be a flood or a scan |
| `explain_prediction(record_id, target_class)` | the 3 inputs that pushed the detector most towards or away from a class (SHAP). Without `target_class` it explains the predicted class |
| `retrieve_knowledge(query)` | the 2 best passages for the query (BM25 word matching), with their source URL and access date |

A tool raises `ToolError` for a bad input (e.g. an unknown record); the harness logs it as a failed call and shows
the error to the model.

## 5. Following one run in the files

For investigation `rec10447-qwen2-5-3b-20261213-222935` in `traces/eval/`:
- `.jsonl` is the trace: every LLM call, tool call (with its evidence IDs), reminder, the final answer and the
  validation, in order.
- `.assessment.json` is the final answer plus the detector output and status.
- `.report.md` is the readable incident report; each claim lists its evidence IDs and which tool call made them.
- Its row in `artifacts/eval_test_v1.csv` has the totals: time, tokens, calls, energy, memory.
