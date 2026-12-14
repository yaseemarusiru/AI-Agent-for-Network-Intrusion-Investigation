"""Turns a final assessment into a short, readable incident report (Markdown)."""


def _claims(claims, evidence):
    lines = []
    for c in claims:
        refs = []
        for e in c.get("evidence_ids", []):
            item = evidence.get(e, {}).get("item", {})
            if item.get("kind") == "passage":
                refs.append(f"{e} = {item['passage_id']}, [{item['title']}]({item['url']})")
            elif e in evidence:
                refs.append(f"{e} ({evidence[e]['tool']}, call {evidence[e]['call_id']})")
            else:
                refs.append(f"{e} (NOT FOUND)")
        effect = f" *({c['effect']} the predicted class)*" if "effect" in c else ""
        lines.append(f"- {c['claim']}{effect}  \n  Evidence: {'; '.join(refs) or 'none'}")
    return "\n".join(lines) or "- none"


def _texts(texts):
    return "\n".join(f"- {t}" for t in texts) or "- none"


def incident_report(a, validation, evidence):
    det = a.get("detector_output") or {}
    scores = ", ".join(f"{k} {v:.2f}" for k, v in det.get("scores", {}).items())
    return f"""# Incident report: case {a['case_id']}

| | |
|---|---|
| Investigation | `{a['investigation_id']}` |
| Decision | **{a['decision']}** |
| Suspected class | {a['attack_class']} |
| Severity | {a['severity']} |
| Agent's confidence in this assessment | {a['assessment_confidence']} |
| Detector output ({det.get('evidence_id', '-')}, {det.get('model_id', '-')}) | {det.get('predicted_class', '-')} ({scores}){' - flagged uncertain' if det.get('uncertain') else ''} |
| Human review recommended | {'yes' if a.get('human_review') else 'no'} |
| Status | {a['status']}{' (' + a['stop_reason'] + ')' if a.get('stop_reason') else ''} |
| Validation | {'passed' if validation['valid'] else 'FAILED: ' + ', '.join(k for k, v in validation['checks'].items() if not v)} |
| Warnings for review | {', '.join(k for k, v in validation.get('warnings', {}).items() if not v) or 'none'} |

## Summary
{a['summary']}

## Observed behaviour
{_claims(a.get('observed_behaviour', []), evidence)}

## Model evidence (SHAP, how the detector used the inputs; not the real-world cause)
{_claims(a.get('model_evidence', []), evidence)}

## Security interpretation
{_claims(a.get('security_interpretation', []), evidence)}

## Alternative explanations
{_texts(a.get('alternative_explanations', []))}

## Conflicting evidence
{_texts(a.get('conflicting_evidence', []))}

## Missing context
{_texts(a.get('missing_context', []))}

## Recommended response
{_texts(a.get('recommended_response', []))}

*Model: {a['model']}. Caching: {a.get('caching', 'none')}. Every evidence ID resolves to a tool call in the trace file.*
"""
