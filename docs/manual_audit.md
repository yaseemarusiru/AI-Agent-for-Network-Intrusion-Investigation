# Manual audit of 3 investigations

The validator checks that an answer is well-formed and that every claim cites evidence IDs that exist.
It does **not** check whether a claim is true or whether the conclusion follows. This audit does that by hand.

All three are from the test run `artifacts/eval_test_v1.csv`, normal setup, code `1945c3cfd41e`.

| # | Case | True class | Agent said | Validator | Why this one |
|---|---|---|---|---|---|
| A | 7849 | bruteforce (ftp) | attack / bruteforce | passed | correct and valid: is a "good" answer really good? |
| B | 36621 | dos (difficult: detector wrong) | benign, high confidence | passed | wrong but passed the validator |
| C | 10447 | probe (portscan_tcp) | benign, but class probe | failed | detector right (probe 0.82), agent overruled it |

Files for each case (open the `.report.md` first, then check claims in the `.jsonl` trace):

- A: `traces/eval/rec7849-qwen2-5-3b-20261213-205831.report.md` / `.jsonl`
- B: `traces/eval/rec36621-qwen2-5-3b-20261213-231854.report.md` / `.jsonl`
- C: `traces/eval/rec10447-qwen2-5-3b-20261213-222935.report.md` / `.jsonl`

## How to check one claim

1. Read the claim and its evidence IDs (e.g. `E10`).
2. In the `.jsonl`, find the `tool_call` event whose `evidence_ids` contains that ID and read the item.
3. Mark the claim:
   - **Supported**: the evidence says what the claim says.
   - **Partly**: right direction, but the claim overstates or adds something.
   - **Unsupported**: the evidence does not say this.
   - **Wrong**: the evidence says the opposite.

## Checklist per case

| Question | A | B | C |
|---|---|---|---|
| Claims checked (number) | | | |
| Supported / partly / unsupported / wrong | | | |
| Does the decision follow from the cited evidence? | | | |
| Did the agent ignore evidence that points the other way? | | | |
| Is the confidence level reasonable? | | | |
| Should it have asked for human review? | | | |
| Is the recommended response safe? | | | |
| Did the validator's verdict match your verdict? | | | |

## Notes

(Write what you found in your own words: one short paragraph per case.)

- A:
- B:
- C:
