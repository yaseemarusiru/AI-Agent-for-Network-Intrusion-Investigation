# Demo video script (5 minutes or less)

What the brief asks the video to show, and where it appears below:

| Brief asks for | Scene |
|---|---|
| Open model identifier and local environment | 2 |
| Choosing a held-out case and sending the request | 3 |
| Tools actually running, with call IDs and evidence visible | 4 |
| Detector prediction, explanation, traffic observations, retrieved passages | 5 |
| Final assessment: citations, justification, uncertainty, recommended response | 5 |
| Validation result and normal vs efficient resource use | 6 |

**Case to use: 16721** (a SYN flood, DoS, from the test cases). In the test run the normal setup got it right and it
passed the validator. A live run on its own is not guaranteed to give the same result (Ollama's cache state can
change the output), so **do one full dry run of 16721 first** and check it is still correct and valid. The repeat
runs of 16721 also show how stable it is. If the live run differs, show what actually happened; do not re-record
until you get the "right" answer.

## Before recording

- Close other programs. Make the terminal and notebook font large.
- Start Ollama, then warm the model up once so the first call in the video is not slow:
  `ollama run qwen2.5:3b "hi"` (exit with `/bye`).
- Open three windows: a terminal in the project folder, VS Code (or Explorer) with the `traces/demo/` folder,
  and `notebooks/04_agent_results.ipynb`. Demo runs go to `traces/demo/` (not uploaded), so they never mix with the development or test traces.
- The investigation takes about 5 minutes. Record it all, then **speed up the waiting parts** in the editor and put
  "sped up" on screen. Do not cut out the tool calls.

## Scene 1: What this is (0:00-0:20)

Show: the README on GitHub.

Say: "This is my AI agent for investigating network intrusion alerts. It runs a small open model on my laptop,
uses four tools to collect evidence, and writes an assessment where every claim points to a piece of evidence."

## Scene 2: Model and environment (0:20-0:50)

Show, in the terminal:
```
ollama --version
ollama list
```
and the laptop's CPU and RAM (Windows Settings > System > About).

Say: "The model is Qwen 2.5 3B Instruct, `qwen2.5:3b` in Ollama, 4-bit quantised, about 1.9 GB. It runs locally on
this laptop's CPU, an Intel Core Ultra 7 with 32 GB RAM, no GPU. No cloud model is used."

## Scene 3: Pick a held-out case and send the request (0:50-1:15)

Show: `artifacts/eval_cases.csv`, the row `16721,random syn`.

Say: "These are my 27 test cases. I picked them before running anything, and they come from the test split that was
never used for training or tuning. I'll investigate case 16721."

Run:
```
.venv\Scripts\python.exe -I agent\harness.py --record 16721 --model qwen2.5:3b --trace-subdir demo
```

## Scene 4: The tools running (1:15-2:30, sped up)

Show: the new `.jsonl` file appearing in `traces/demo/` and growing. Open it once a few tool calls are in.

Say: "While it runs, every step goes into this trace file. Here the model calls `inspect_traffic`, `run_detector`
and `explain_prediction`: each call has a call ID, C1, C2, C3, and every item a tool returns gets an evidence ID,
E1, E2 and so on. Here it got a reminder to search the knowledge base, and it calls `retrieve_knowledge`."

When it finishes, the terminal prints the assessment, the validation and the totals.

## Scene 5: The answer (2:30-3:45)

Show: the new `.report.md` file in `traces/demo/` (open it with Markdown preview).

Point at each part and say:
- Table at the top: "The detector says DoS with a high score, and it is not uncertain."
- Observed behaviour: "What the traffic shows compared with normal traffic, for example the connection was refused,
  citing E-numbers from inspect_traffic."
- Model evidence: "The SHAP explanation: which inputs pushed the detector towards its answer."
- Security interpretation: "The passages it retrieved, from MITRE ATT&CK and the Zeek documentation, with links."
- Alternatives, missing context, confidence: "It also lists what else this could be and what it does not know."
- Recommended response: "And what an analyst should do next."

## Scene 6: Validation and efficiency (3:45-4:40)

Show: the `validation:` part printed in the terminal (`"valid": true` and the list of checks).

Say: "The validator checked that all four tools ran, every cited evidence ID really exists in the trace, and each
section cites the right tool. Passing means the answer is well-formed and traceable, not that it is correct; that
is why I also audited cases by hand."

Show: notebook 04, the efficiency table.

Say: "I compared two setups of the same model on all 27 cases. The efficient one allows one explanation and one
knowledge search. It was about 16% faster and used about 16% less energy, but it got 3 fewer cases right."

## Scene 7: Wrap-up (4:40-5:00)

Say: "The main lesson: the agent makes the detector's decision explainable and checkable, but on this data it was
not more accurate than the detector alone. Thank you."

## If something goes wrong while recording

- The run gives a different answer from the dry run: keep it and say what happened. Picking a retake for the right answer would be misleading.
- Ollama error: restart Ollama, warm up again, and re-record.
- It runs over 5 minutes of video: speed up the waiting more, or shorten scene 1.
