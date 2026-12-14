# Manual audit of 4 investigations

The validator checks that an answer is well-formed and that every claim cites evidence IDs that exist.
It does **not** check whether a claim is true or whether the conclusion follows. This audit does that by hand,
following the brief's four points: numerical accuracy, agreement with the explanation output, whether cited
passages support the claims, and how alternatives and uncertainty are handled.

All four are from the test run `artifacts/eval_test_v1.csv`, normal setup, code `1945c3cfd41e`.
True labels were looked up only for the audit, after the runs.

| # | Case | True class | Detector | Agent said | Validator | Why this one |
|---|---|---|---|---|---|---|
| D | 38306 | benign (DNS) | benign 0.998 | benign | passed | representative benign case |
| A | 7849 | bruteforce (ftp) | bruteforce 0.998 | attack / bruteforce | passed | representative attack: is a "good" answer really good? |
| B | 36621 | dos (tcp_ack) | benign 0.677 | benign, high confidence | passed | difficult (detector wrong): wrong but passed the validator |
| C | 10447 | probe (portscan_tcp) | probe 0.824 | benign, but class probe | failed | detector right, agent overruled it |

Files for each case: `traces/eval/rec<case>-qwen2-5-3b-....report.md` and `.jsonl`; each claim with its cited
evidence is laid out in `manual_audit_worksheet.md`.

## Marks

- **Supported**: the evidence says what the claim says.
- **Partly**: right direction, but the claim overstates, adds something, or cites the wrong source.
- **Unsupported**: the cited evidence does not say this.
- **Wrong**: the evidence says the opposite, or the claim contradicts other evidence in the trace.

## Results

| | D | A | B | C | All |
|---|---|---|---|---|---|
| Claims checked | 8 | 4 | 4 | 3 | 19 |
| Supported / partly / unsupported / wrong | 5 / 1 / 2 / 0 | 0 / 1 / 3 / 0 | 2 / 0 / 0 / 2 | 1 / 1 / 0 / 1 | 8 / 3 / 5 / 3 |
| Does the decision follow from the cited evidence? | yes, mainly from the detector | only through the detector; its own claims don't show brute force | no: its own observations point to an attack | no: contradicts the detector and its own model claim |
| Did it ignore evidence pointing the other way? | no | n/a (ignored its best evidence: ftp and history never seen in benign, E3/E9) | yes: no replies at all (E12, E13), history "A" never seen in benign (E9), 40-byte packets | yes: REJ almost never in benign (E7: 0.02%), history SrR never (E9), probe 0.82 (E20) |
| Is the confidence level reasonable? | yes | too high for one flow | no ("high") | no ("high") |
| Should it have asked for human review? | no | could have (one flow can't show repeated logins) | yes | yes |
| Is the recommended response safe? | none given | vague ("further investigation into the history feature") | no ("no action") | no ("no further action") |
| Did the validator's verdict match the audit? | passed, but 3 of 8 claims weak | passed, but 0 of 4 claims fully supported | **passed, but wrong** | failed (structurally: bad ID, class mismatch) |

Only 8 of 19 claims (42%) are fully supported by the evidence they cite, although 3 of the 4 answers passed the validator.

## Findings by audit point

- **Numerical accuracy: good.** Every number the agent quoted was copied correctly (e.g. 651.842686 s, 0.9978).
  The errors are in interpretation, not in copying.
- **Agreement with the explanation output: mixed.** Correct in D and C. In A, the model-evidence claim talks
  about conn_state, but no SHAP value for it was returned; the real top driver (dst_port=21, +0.41) is not
  mentioned. In B, both SHAP signs are reversed. In none of the four does the agent state the explained class
  and the probability scale. In all four, the two allowed explain calls went to benign and bruteforce in the
  first turn, before the detector result was known, so dos and probe were never explained: in C the predicted
  class (probe) has no explanation, and in B the true class (dos) was never examined.
- **Do cited passages support the claims? No, in all four.** The retrieved passages are Zeek definitions or,
  in D, MITRE DoS text for a benign DNS case. None of the security-interpretation claims is supported by the
  passage it cites. In A, B and C no MITRE passage for the suspected attack was retrieved at all.
- **Alternatives and uncertainty: weak.** All four say confidence high and no human review. Alternatives are
  empty in D, A and C, and generic in B. B's "conflicting evidence" entry ("the detector's prediction is not
  uncertain") is not conflicting evidence, and C's "missing context" repeats the summary.

## Notes per case

- **D (38306, benign, correct).** The best of the four. Observed behaviour and two of three model-evidence
  claims are right. But the third model-evidence claim cites traffic statistics instead of SHAP, and the
  security interpretation cites two DoS passages as support for "benign DNS", which they do not support. The
  conclusion is right because the detector (0.998) and the traffic both point to benign, not because of the
  knowledge step. The agent also wrote its own "DNS" knowledge passage and passed it to `retrieve_knowledge` as
  an argument (call C8); the harness rejected the call, so the invented text never became evidence.
- **A (7849, bruteforce, correct).** The decision is right but the justification is mostly unsupported: the
  claims about SF cite evidence that does not show SF, and SF (a normal open and close) does not indicate brute
  force. The strongest evidence, that service ftp and history ShAdtDTaFf never occur in benign training traffic
  (E3, E9), is not cited. "Missing context" says the record has no history information, which is false (E9).
  A single FTP connection cannot show repeated login attempts, so high confidence without review is overstated.
- **B (36621, tcp_ack DoS, wrong).** The clearest case of "valid but wrong". The agent correctly observed a
  651 s connection with 1.2 million packets, far above the benign range. The evidence it did not cite completes
  the picture: no reply packets at all (E12, E13), only ACKs (history "A", E9), and 40 bytes per packet
  (48,184,960 / 1,204,624), i.e. empty TCP headers at about 1,850 packets per second, which is what an ACK
  flood looks like. It then reversed both SHAP signs and concluded "benign, no action", following the detector
  (benign 0.68, the weakest detector score of the four). The validator passed it.
- **C (10447, portscan, wrong).** The detector said probe (0.82). The agent's own model-evidence claim says
  REJ pushes away from benign, yet its security interpretation says REJ supports benign, citing an ID that does
  not exist. REJ occurs in 0.02% of benign connections and history SrR never does (E7, E9). The validator failed
  it, but only for structural reasons (unknown ID, benign decision with class probe), not because the
  reasoning was wrong.

## What this means for the report

- Passing the validator is not evidence that an answer is correct or well-justified (B).
- The knowledge step adds little: retrieval returned definitions, not attack mechanisms, and the agent cited
  them as if they supported its conclusion. An unsupported-claim rate based only on "the ID exists" undercounts
  this.
- The agent overstates certainty: no case asked for human review, including the two wrong ones.
