# Results from `artifacts/eval_test_v1.csv`

Code version(s): 1945c3cfd41e. Runs (excluding warm-up): 54.

Idle CPU power: 6.12 W at batch start; after batch 3.41, 2.7, 2.71 W (mean 2.94 W).

## Verdicts per setup

| variant | correct | wrong | wrong_type | insufficient | incomplete |
|---|---|---|---|---|---|
| efficient | 14 | 7 | 1 | 4 | 1 |
| normal | 17 | 8 | 1 | 0 | 1 |

## Verdicts per setup and case group

| case_group | variant | correct | wrong | wrong_type | insufficient | incomplete |
|---|---|---|---|---|---|---|
| difficult (detector wrong) | efficient | 0 | 3 | 1 | 2 | 0 |
| difficult (detector wrong) | normal | 0 | 5 | 1 | 0 | 0 |
| random | efficient | 14 | 4 | 0 | 2 | 1 |
| random | normal | 17 | 3 | 0 | 0 | 1 |

## Validator result vs verdict (validity is not correctness)

| variant | verdict | failed | passed |
|---|---|---|---|
| efficient | correct | 2 | 12 |
| efficient | incomplete | 1 | 0 |
| efficient | insufficient | 1 | 3 |
| efficient | wrong | 5 | 2 |
| efficient | wrong_type | 0 | 1 |
| normal | correct | 3 | 14 |
| normal | incomplete | 1 | 0 |
| normal | wrong | 4 | 4 |
| normal | wrong_type | 1 | 0 |

## Detector alone vs agent (per case, correct answers)

| case_group | cases | detector_correct | agent_efficient_correct | agent_normal_correct |
|---|---|---|---|---|
| difficult (detector wrong) | 6 | 0 | 0 | 0 |
| random | 21 | 21 | 14 | 17 |

## Efficiency, mean per run over the 25 cases completed by every setup (paired)

Prompt tokens are summed over all LLM calls of a run (Ollama's prefix cache means fewer were computed). Model size is Ollama's /api/ps size; peak process RSS drifts upward and is not reported as model memory.


| index | efficient | normal |
|---|---|---|
| runs | 25.0 | 25.0 |
| time_s | 284.654 | 337.892 |
| llm_calls | 4.84 | 5.24 |
| tool_calls | 4.28 | 7.16 |
| refused_calls | 0.28 | 1.92 |
| prompt_tokens_summed | 10240.76 | 12939.4 |
| output_tokens | 1300.68 | 1421.72 |
| final_output_tokens_max | 876.0 | 821.0 |
| cpu_energy_total_Wh | 0.809 | 0.958 |
| cpu_above_start_idle_Wh | 0.322 | 0.38 |
| cpu_above_after_idle_Wh | 0.575 | 0.68 |
| ram_energy_modelled_Wh | 1.591 | 1.886 |
| model_size_mb | 2421.0 | 2421.0 |
| harness_mb | 210.0 | 210.0 |

Efficient vs normal: time_s -16%, tool_calls -40%, prompt_tokens_summed -21%, cpu_energy_total_Wh -16%

wall_time_s: efficient lower in 20/25 cases, median ratio 0.85 (middle half 0.77-0.94), Wilcoxon signed-rank p = 0.0006

cpu_energy_Wh: efficient lower in 20/25 cases, median ratio 0.85 (middle half 0.78-0.95), Wilcoxon signed-rank p = 0.0006


## Reruns (same code, same settings)

| variant | record_id | verdict_first | verdict_rerun | stop_reason_first | stop_reason_rerun | wall_time_s_first | wall_time_s_rerun | cpu_energy_Wh_first | cpu_energy_Wh_rerun |
|---|---|---|---|---|---|---|---|---|---|
| normal | 57461 | incomplete | incomplete | LLM error: HTTP Error 500: Internal Server Error | LLM error: HTTP Error 500: Internal Server Error | 83.16 | 80.09 | 0.2432 | 0.2364 |
| efficient | 57461 | correct | correct | nan | nan | 256.72 | 247.46 | 0.7287 | 0.706 |
| normal | 11811 | correct | correct | nan | nan | 330.12 | 316.61 | 0.9251 | 0.9028 |
| efficient | 11811 | correct | correct | nan | nan | 273.04 | 252.9 | 0.7732 | 0.7227 |
| normal | 6073 | correct | correct | nan | nan | 317.3 | 312.79 | 0.9014 | 0.8902 |
| efficient | 6073 | incomplete | incomplete | LLM error: HTTP Error 500: Internal Server Error | LLM error: HTTP Error 500: Internal Server Error | 96.0 | 93.35 | 0.2809 | 0.272 |


## Tool-failure diagnostic

| disabled_tools | record_id | variant | true_class | status | stop_reason | agent_decision_raw | decision | predicted_class | valid | llm_calls | tool_calls | failed_tool_calls |
|---|---|---|---|---|---|---|---|---|---|---|---|---|
| run_detector | 46064 | normal | benign | incomplete | nan | insufficient_evidence | insufficient_evidence | unknown | False | 7 | 5 | 3 |
| run_detector | 7849 | normal | bruteforce | incomplete | nan | benign | insufficient_evidence | unknown | False | 7 | 8 | 3 |
| run_detector | 16721 | normal | dos | incomplete | nan | insufficient_evidence | insufficient_evidence | unknown | False | 6 | 7 | 2 |
| run_detector | 8965 | normal | probe | incomplete | nan | insufficient_evidence | insufficient_evidence | unknown | False | 6 | 7 | 2 |
| retrieve_knowledge | 46064 | normal | benign | incomplete | nan | benign | insufficient_evidence | unknown | False | 8 | 7 | 4 |
| retrieve_knowledge | 7849 | normal | bruteforce | incomplete | nan | attack | insufficient_evidence | unknown | False | 8 | 8 | 2 |
| retrieve_knowledge | 16721 | normal | dos | incomplete | nan | attack | insufficient_evidence | unknown | False | 7 | 8 | 2 |
| retrieve_knowledge | 8965 | normal | probe | incomplete | nan | insufficient_evidence | insufficient_evidence | unknown | False | 7 | 8 | 2 |
| run_detector explain_prediction | 46064 | normal | benign | incomplete | nan | insufficient_evidence | insufficient_evidence | unknown | False | 6 | 4 | 3 |
| run_detector explain_prediction | 7849 | normal | bruteforce | incomplete | nan | insufficient_evidence | insufficient_evidence | unknown | False | 7 | 8 | 7 |
| run_detector explain_prediction | 16721 | normal | dos | incomplete | nan | insufficient_evidence | insufficient_evidence | unknown | False | 8 | 8 | 7 |
| run_detector explain_prediction | 8965 | normal | probe | incomplete | nan | insufficient_evidence | insufficient_evidence | unknown | False | 8 | 8 | 7 |


## Repeated runs (same case, same setup)

cv = standard deviation / mean.


| record_id | variant | runs | verdicts | valid | time_mean_s | time_min_s | time_max_s | time_cv | energy_mean_Wh | energy_cv | prompt_tokens_min | prompt_tokens_max |
|---|---|---|---|---|---|---|---|---|---|---|---|---|
| 8965 | efficient | 3 | correct | 3 | 242.48 | 199.08 | 320.23 | 0.278 | 0.692 | 0.273 | 10632 | 10671 |
| 8965 | normal | 3 | correct | 3 | 255.993 | 213.2 | 320.19 | 0.221 | 0.726 | 0.219 | 11828 | 12105 |
| 16721 | efficient | 3 | correct | 3 | 249.667 | 220.83 | 298.36 | 0.17 | 0.71 | 0.166 | 11249 | 11249 |
| 16721 | normal | 3 | correct | 2 | 281.74 | 225.48 | 350.09 | 0.224 | 0.795 | 0.217 | 12465 | 13400 |
| 46064 | efficient | 3 | correct | 3 | 210.82 | 181.87 | 255.73 | 0.187 | 0.574 | 0.12 | 10472 | 10489 |
| 46064 | normal | 3 | correct | 2 | 350.913 | 299.6 | 434.05 | 0.207 | 0.936 | 0.12 | 12653 | 13595 |

| record_id | variant | 1 | 2 | 3 |
|---|---|---|---|---|
| 8965 | efficient | 320.2 | 208.1 | 199.1 |
| 8965 | normal | 320.2 | 234.6 | 213.2 |
| 16721 | efficient | 298.4 | 229.8 | 220.8 |
| 16721 | normal | 350.1 | 225.5 | 269.6 |
| 46064 | efficient | 255.7 | 194.9 | 181.9 |
| 46064 | normal | 434.0 | 319.1 | 299.6 |
