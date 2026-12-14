# Harness and prompt changes made on validation cases

All tuning used **validation** records only (8949, 37574, 29, 30, 10850, 10864). The 27 test cases in
`artifacts/eval_cases.csv` were not run until the code was frozen. Each trace records a `code_version`.

| # | Change | Reason (what a validation trace showed) |
|---|---|---|
| 1 | Shorter tool outputs (no duplicated fields, top-3 SHAP, top-2 passages), max 2 knowledge searches | First run took 465 s and 15,929 prompt tokens; the model made 5 searches |
| 2 | Output limit 512 → 1024 tokens; cut-off recorded | The final JSON used 497 of 512 tokens |
| 3 | Validator: contradiction check against inspect_traffic positions; project-note citations do not count as support | Case 8949 claimed "duration within the typical range" when the tool said "below", and cited the project note as support |
| 4 | Budget refusals counted separately from tool errors | Refused searches looked like tool failures |
| 5 | Knowledge base: verbatim excerpts with access dates instead of summaries; project note removed from search | Summaries could carry wrong details; the project note took search slots |
| 6 | Final assessment split into observed behaviour / model evidence / security interpretation / uncertainty; detector output copied by the harness | Part 3.2 of the brief; findings were vague ("The connection is benign") |
| 7 | Output cut-off in the tool phase made recoverable | Case 37574 stopped completely after one over-long reply |
| 8 | Flood/scan limitation moved from the system prompt to a `project_caveat` item, shown only for tcp/REJ/Sr records | Cases 29, 30 and 8949 claimed a refused SYN that the record did not have |
| 9 | Validator: severity consistency; stated values (state, history, port, proto) checked as warnings | Case 29 said "insufficient evidence" with severity high; case 30 stated REJ/Sr for an SF record |
| 10 | Reminder for a missing tool made firmer ("…can only be insufficient_evidence") | Case 10850 ignored two vague reminders |
| 11 | Reminder changed again to say only what to do ("call retrieve_knowledge now with a short query…") | Change 10 backfired: in 4 of 5 cases the model answered "insufficient_evidence" instead of calling the tool |
| 12 | explain_prediction description: leave target_class out to explain the predicted class; validator warns if the predicted class was never explained; warnings for wrong claims about the detector's class or uncertain flag | Case 10850 explained "benign" (earlier "bruteforce") although the detector said DoS; case 8949 called a non-uncertain prediction "uncertain" |
| 13 | Final prompt: cite the E-number of a passage, not its passage_id; validator resolves a passage_id to its evidence ID only if that passage was returned in the same investigation (listed separately) | Case 37574 (new run) was correct but invalid because it cited K-ZEEK-STATE-1/2 instead of E-numbers |
| 14 | At most 2 explain_prediction calls per investigation (refusals recorded as budget_refused) | Case 37574 explained all 4 classes (4 calls, 482 s, slowest run) |
| 15 | At most 6 evidence IDs per claim (enforced by the output schema); a cut-off or invalid final answer is retried with a message asking for a shorter answer | Efficient variant, case 30: the final JSON repeated "E25" until the 1,024-token limit, twice; at temperature 0 an unchanged retry gives the same output. Seen only in this run (checked all 31 Qwen 3B finals); the fix applies to both variants |
| 16 | Efficient variant: removed "at most 2 claims per section", kept 1 explain and 1 knowledge search | With it, case 37574 copied the model-evidence claim into the security section (invalid) and case 10850 answered insufficient_evidence |
