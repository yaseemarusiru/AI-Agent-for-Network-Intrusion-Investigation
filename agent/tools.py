"""The agent's four tools. Each returns a dict with a list of evidence items.

The harness gives every evidence item an ID; tools never see labels of
validation/test records.
"""
import json
import math
import re
from collections import Counter
from pathlib import Path

import joblib
import numpy as np
import pandas as pd
import shap

ROOT = Path(__file__).resolve().parent.parent
CONFIG = json.loads((ROOT / "artifacts/detector_config.json").read_text())
FEATURES = CONFIG["features"]
CLASSES = CONFIG["classes"]
TEXT_COLS = ["proto", "service", "conn_state", "history"]
ID_COLS = ["row_id", "uid", "src_ip", "src_port", "dst_ip", "dst_port"]

MODEL = joblib.load(ROOT / "artifacts/detector_rf.joblib")
MODEL.set_params(forest__n_jobs=1)
REFERENCE = pd.read_csv(ROOT / "artifacts/benign_reference_train.csv", index_col=0)

# records the agent may investigate: validation and test rows, without label columns
# (made from data/clean_4class_split.csv by notebook 03's split; no labels inside)
RECORDS = pd.read_csv(ROOT / "artifacts/investigation_records.csv").set_index("row_id")
# share of benign TRAINING connections with each text value (weighted by how often each pattern occurred)
BENIGN_SHARE = json.loads((ROOT / "artifacts/benign_text_share_train.json").read_text())

_EXPLAINER = shap.TreeExplainer(MODEL.named_steps["forest"])
# column order after the encoder: text columns first, then the rest
_ENCODED_NAMES = [c for c in TEXT_COLS if c in FEATURES] + [c for c in FEATURES if c not in TEXT_COLS]


class ToolError(Exception):
    """Bad input or a record that does not exist."""


def _record(record_id):
    try:
        record_id = int(record_id)
    except (TypeError, ValueError):
        raise ToolError(f"record_id must be an integer, got {record_id!r}")
    if record_id not in RECORDS.index:
        raise ToolError(f"record {record_id} is not in the investigation set")
    return record_id, RECORDS.loc[record_id]


def _plain(v):
    return v.item() if isinstance(v, np.generic) else v


def inspect_traffic(record_id):
    """Raw fields of one connection, compared with typical benign training traffic."""
    record_id, row = _record(record_id)
    items = [{"kind": "record", "record_id": record_id, "fields": {c: _plain(row[c]) for c in ID_COLS[1:]}}]
    for f in FEATURES:
        if f in TEXT_COLS:
            share = BENIGN_SHARE[f].get(row[f], 0.0)
            items.append({"kind": "benign_comparison", "feature": f, "value": row[f],
                          "share_of_benign_connections_with_this_value": round(share, 4)})
        elif f in REFERENCE.index and f != "dst_port":
            ref = REFERENCE.loc[f]
            value = float(row[f])
            position = "below" if value < ref["25%"] else "above" if value > ref["75%"] else "within"
            items.append({"kind": "benign_comparison", "feature": f, "value": value,
                          "benign_median": round(float(ref["50%"]), 4),
                          "benign_typical_range": [round(float(ref["25%"]), 4), round(float(ref["75%"]), 4)],
                          "position": f"{position} the typical benign range"})
    return {"record_id": record_id, "items": items}


def run_detector(record_id):
    """Random Forest prediction for one connection."""
    record_id, row = _record(record_id)
    scores = MODEL.predict_proba(row[FEATURES].to_frame().T)[0]
    best = int(np.argmax(scores))
    items = [{
        "kind": "prediction", "record_id": record_id, "model_id": CONFIG["model_id"],
        "predicted_class": CLASSES[best],
        "scores": {c: round(float(s), 4) for c, s in zip(CLASSES, scores)},
        "uncertain": bool(scores[best] < CONFIG["uncertain_threshold"]),
        "uncertain_threshold": CONFIG["uncertain_threshold"]}]
    if row["proto"] == "tcp" and row["conn_state"] == "REJ" and row["history"] == "Sr":
        items.append({"kind": "project_caveat", "source": "project analysis (not the detector, not an external source)",
                      "text": "This is a single refused SYN connection (tcp, REJ, history Sr). In this data such a connection "
                              "can belong to a SYN flood or a port scan; the detector separates them mainly by destination port."})
    return {"record_id": record_id, "items": items}


def explain_prediction(record_id, target_class=None, top_k=3):
    """SHAP contributions of the inputs to one class score (default: the predicted class)."""
    record_id, row = _record(record_id)
    x = row[FEATURES].to_frame().T
    encoded = MODEL.named_steps["prep"].transform(x)
    scores = MODEL.predict_proba(x)[0]
    if target_class is None:
        target_class = CLASSES[int(np.argmax(scores))]
    if target_class not in CLASSES:
        raise ToolError(f"target_class must be one of {CLASSES}, got {target_class!r}")
    k = CLASSES.index(target_class)
    values = np.asarray(_EXPLAINER.shap_values(encoded))
    contrib = values[0, :, k] if values.ndim == 3 else values[k][0]
    base = np.ravel(_EXPLAINER.expected_value)[k]
    order = np.argsort(-np.abs(contrib))[:int(top_k)]
    items = [{"kind": "feature_contribution", "target_class": target_class, "feature": _ENCODED_NAMES[i],
              "value": _plain(row[_ENCODED_NAMES[i]]), "contribution": round(float(contrib[i]), 4),
              "direction": "towards" if contrib[i] > 0 else "away from"} for i in order]
    return {"record_id": record_id, "explained_class": target_class,
            "output_scale": "probability of the explained class (0-1); base_score + all contributions = class_score",
            "base_score": round(float(base), 4), "class_score": round(float(scores[k]), 4), "items": items,
            "note": "SHAP shows how the model used each input, not the real-world cause."}


# ---- knowledge retrieval: BM25 over the local passages ----
# only external sources are searchable; project notes go in the system prompt instead
PASSAGES = [p for p in (json.loads(l) for l in (ROOT / "knowledge/passages.jsonl").read_text(encoding="utf-8").splitlines() if l.strip())
            if p["source_type"] == "external"]


def _tokens(text):
    # lower case, and drop a plural "s" so "scans" matches "scan"
    return [w[:-1] if len(w) > 3 and w.endswith("s") and not w.endswith("ss") else w
            for w in re.findall(r"[a-z0-9]+", text.lower())]


_DOCS = [_tokens(p["title"] + " " + p["text"]) for p in PASSAGES]
_DF = Counter(t for d in _DOCS for t in set(d))
_AVG = sum(len(d) for d in _DOCS) / len(_DOCS)


def _bm25(query, doc, k1=1.5, b=0.75):
    tf = Counter(doc)
    n = len(_DOCS)
    return sum(math.log(1 + (n - _DF[t] + 0.5) / (_DF[t] + 0.5)) * tf[t] * (k1 + 1)
               / (tf[t] + k1 * (1 - b + b * len(doc) / _AVG)) for t in _tokens(query) if t in tf)


def retrieve_knowledge(query, top_k=2):
    """Best-matching passages from the local knowledge base."""
    if not isinstance(query, str) or not query.strip():
        raise ToolError("query must be a non-empty string")
    ranked = sorted(((_bm25(query, d), i) for i, d in enumerate(_DOCS)), reverse=True)
    items = [{"kind": "passage", "passage_id": PASSAGES[i]["passage_id"], "title": PASSAGES[i]["title"],
              "url": PASSAGES[i]["url"], "source_version": PASSAGES[i]["source_version"],
              "accessed": PASSAGES[i]["accessed"], "source_type": PASSAGES[i]["source_type"],
              "text": PASSAGES[i]["text"], "score": round(s, 3),
              **({"dataset_mapping": PASSAGES[i]["dataset_mapping"]} if "dataset_mapping" in PASSAGES[i] else {})}
             for s, i in ranked[:int(top_k)] if s > 0]
    if not items:
        raise ToolError(f"no passage matches {query!r}")
    return {"query": query, "items": items}


TOOLS = {"inspect_traffic": inspect_traffic, "run_detector": run_detector,
         "explain_prediction": explain_prediction, "retrieve_knowledge": retrieve_knowledge}
