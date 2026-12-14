"""Agent harness: connects a local Ollama model to the four tools.

Run one investigation:
    python agent/harness.py --record 17361 --model qwen2.5:3b
Rerun an investigation with the settings stored in its trace:
    python agent/harness.py --rerun traces/dev/<investigation_id>.jsonl
Validate a finished trace again:
    python agent/harness.py --validate traces/dev/<investigation_id>.jsonl
"""
import argparse
import hashlib
import json
import re
import sys
import time
import urllib.request
from datetime import datetime, timezone
from pathlib import Path

import psutil

sys.path.insert(0, str(Path(__file__).resolve().parent))
import tools  # noqa: E402
from report_md import incident_report  # noqa: E402

ROOT = Path(__file__).resolve().parent.parent
TRACE_DIR = ROOT / "traces"
OLLAMA = "http://localhost:11434/api/chat"

DEFAULTS = {
    "model": "qwen2.5:3b",
    "temperature": 0, "seed": 42, "num_ctx": 8192, "num_predict": 1024,
    "max_tool_calls": 10, "max_llm_calls": 12, "max_total_tokens": 60000, "max_seconds": 600,
    "max_reminders": 2, "max_knowledge_calls": 2, "max_explain_calls": 2,
    "trace_subdir": "dev",  # trial runs; evaluation runs use "eval"
    "disabled_tools": [],   # diagnostic runs only: these tools fail as "unavailable"
    "variant": "normal", "max_claims_per_section": None,
}
# the efficient variant does less work with the same model and context size (no reload between variants)
VARIANTS = {"normal": {},
            "efficient": {"variant": "efficient", "max_explain_calls": 1, "max_knowledge_calls": 1}}
REQUIRED_TOOLS = ["inspect_traffic", "run_detector", "explain_prediction", "retrieve_knowledge"]

TOOL_SPECS = [
    {"type": "function", "function": {
        "name": "inspect_traffic",
        "description": "Show the fields of one connection record and compare each with typical benign training traffic.",
        "parameters": {"type": "object", "properties": {"record_id": {"type": "integer"}}, "required": ["record_id"]}}},
    {"type": "function", "function": {
        "name": "run_detector",
        "description": "Run the Random Forest intrusion detector on one record. Returns predicted class "
                       "(benign, bruteforce, dos, probe), class scores and an 'uncertain' flag.",
        "parameters": {"type": "object", "properties": {"record_id": {"type": "integer"}}, "required": ["record_id"]}}},
    {"type": "function", "function": {
        "name": "explain_prediction",
        "description": "SHAP explanation of the detector's prediction: which input features pushed it towards or "
                       "away from a class. Leave target_class out to explain the predicted class (recommended); "
                       "give another class only to check an alternative.",
        "parameters": {"type": "object", "properties": {
            "record_id": {"type": "integer"},
            "target_class": {"type": "string", "enum": ["benign", "bruteforce", "dos", "probe"]}},
            "required": ["record_id"]}}},
    {"type": "function", "function": {
        "name": "retrieve_knowledge",
        "description": "Search the local security knowledge base (MITRE ATT&CK, Zeek documentation) and return passages.",
        "parameters": {"type": "object", "properties": {"query": {"type": "string"}}, "required": ["query"]}}},
]

SYSTEM_PROMPT = """You are a network security analyst investigating one network connection record.
Use the tools to collect evidence. A complete investigation uses all four tools:
inspect_traffic, run_detector, explain_prediction and retrieve_knowledge.
Every tool result item has an evidence_id (E1, E2, ...). Only these IDs count as evidence.
If the detector is uncertain, or the traffic evidence contradicts the prediction, collect more evidence
(for example explain_prediction for another class, or retrieve_knowledge about the traffic pattern).
If the evidence is still not enough, the correct conclusion is "insufficient_evidence".
Do not guess facts that no tool returned. When you have enough evidence, reply with a short summary and no tool call."""

FINAL_PROMPT = """Now write the final assessment as JSON. Rules:
- decision: "attack", "benign" or "insufficient_evidence"; attack_class: "benign", "bruteforce", "dos", "probe",
  or "unknown" (with insufficient_evidence).
- observed_behaviour: what the traffic shows and how it differs from typical benign traffic (cite inspect_traffic IDs).
- model_evidence: which features pushed the detector towards or away from its class (cite explain_prediction IDs);
  effect is "supports" or "opposes" the predicted class.
- security_interpretation: how the behaviour relates to an attack mechanism (cite retrieve_knowledge passage IDs).
  A general attack description alone does not prove this case is an attack.
- assessment_confidence is YOUR confidence in the decision, not the detector's score.
- alternative_explanations, conflicting_evidence, missing_context: be honest; if they are serious, choose
  insufficient_evidence or set human_review to true.
- every claim must cite evidence_ids exactly as given (E1, E2, ...). For a passage, cite its E-number, not its
  passage_id (K-...). Do not cite IDs that do not exist."""

_CLAIM = {"type": "object", "properties": {
    "claim": {"type": "string"}, "evidence_ids": {"type": "array", "items": {"type": "string"}, "maxItems": 6}},
    "required": ["claim", "evidence_ids"]}
_MODEL_CLAIM = {"type": "object", "properties": {
    "claim": {"type": "string"}, "evidence_ids": {"type": "array", "items": {"type": "string"}, "maxItems": 6},
    "effect": {"type": "string", "enum": ["supports", "opposes"]}},
    "required": ["claim", "evidence_ids", "effect"]}
_TEXTS = {"type": "array", "items": {"type": "string"}}
ASSESSMENT_SCHEMA = {
    "type": "object",
    "properties": {
        "decision": {"type": "string", "enum": ["attack", "benign", "insufficient_evidence"]},
        "attack_class": {"type": "string", "enum": ["benign", "bruteforce", "dos", "probe", "unknown"]},
        "severity": {"type": "string", "enum": ["none", "low", "medium", "high"]},
        "assessment_confidence": {"type": "string", "enum": ["low", "medium", "high"]},
        "summary": {"type": "string"},
        "observed_behaviour": {"type": "array", "items": _CLAIM},
        "model_evidence": {"type": "array", "items": _MODEL_CLAIM},
        "security_interpretation": {"type": "array", "items": _CLAIM},
        "alternative_explanations": _TEXTS, "conflicting_evidence": _TEXTS, "missing_context": _TEXTS,
        "human_review": {"type": "boolean"},
        "recommended_response": _TEXTS,
    },
    "required": ["decision", "attack_class", "severity", "assessment_confidence", "summary", "observed_behaviour",
                 "model_evidence", "security_interpretation", "alternative_explanations", "conflicting_evidence",
                 "missing_context", "human_review", "recommended_response"],
}
CLAIM_SECTIONS = {"observed_behaviour": "inspect_traffic", "model_evidence": "explain_prediction",
                  "security_interpretation": "retrieve_knowledge"}


def all_claims(assessment):
    return [c for sec in CLAIM_SECTIONS for c in (assessment or {}).get(sec, [])]


class OutputCutOff(Exception):
    """The model hit the output-token limit."""


class BudgetRefused(Exception):
    """A tool call the harness refused because a budget was used up."""


def code_version():
    """Short fingerprint of the code and knowledge base, so runs from different versions can be told apart."""
    h = hashlib.sha256()
    for f in ("agent/harness.py", "agent/tools.py", "knowledge/passages.jsonl", "artifacts/detector_config.json"):
        h.update((ROOT / f).read_bytes())
    return h.hexdigest()[:12]


CODE_VERSION = code_version()  # computed at import, i.e. the code this process actually runs


def now():
    return datetime.now(timezone.utc).isoformat(timespec="milliseconds")


class Trace:
    """Writes one JSON object per line."""

    def __init__(self, investigation_id, folder):
        folder.mkdir(parents=True, exist_ok=True)
        self.path = folder / f"{investigation_id}.jsonl"
        self.path.write_text("")
        self.investigation_id = investigation_id

    def log(self, event, **fields):
        row = {"investigation_id": self.investigation_id, "event": event, "timestamp": now(), **fields}
        with self.path.open("a", encoding="utf-8") as f:
            f.write(json.dumps(row, default=str) + "\n")


def chat(cfg, messages, use_tools=True, schema=None):
    body = {"model": cfg["model"], "messages": messages, "stream": False,
            "options": {k: cfg[k] for k in ("temperature", "seed", "num_ctx", "num_predict")}}
    if use_tools:
        body["tools"] = TOOL_SPECS
    if schema:
        body["format"] = schema
    req = urllib.request.Request(OLLAMA, data=json.dumps(body).encode(), headers={"Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=cfg["max_seconds"]) as r:
        return json.load(r)


def unload_models(keep=None):
    """Unload every model Ollama holds except keep, so memory readings cover one model only."""
    base = OLLAMA.rsplit("/api/", 1)[0]
    with urllib.request.urlopen(base + "/api/ps", timeout=30) as r:
        loaded = [m["name"] for m in json.load(r).get("models", [])]
    for name in loaded:
        if name != keep:
            body = json.dumps({"model": name, "keep_alive": 0}).encode()
            req = urllib.request.Request(base + "/api/generate", data=body, headers={"Content-Type": "application/json"})
            urllib.request.urlopen(req, timeout=60).read()
    for _ in range(30):  # unloading is asynchronous: wait until the runners have exited
        if not any("llama-server" in (p.info["name"] or "").lower() for p in psutil.process_iter(["name"])) or keep:
            break
        time.sleep(1)
    return [m for m in loaded if m != keep]


def ollama_model_size_mb(model):
    """Ollama's own size for the loaded model (weights + context); unlike RSS it does not drift."""
    try:
        with urllib.request.urlopen(OLLAMA.rsplit("/api/", 1)[0] + "/api/ps", timeout=30) as r:
            sizes = [m["size"] for m in json.load(r).get("models", []) if m["name"] == model]
        return round(sizes[0] / 1e6) if sizes else None
    except Exception:
        return None


def ollama_memory_mb():
    total = 0
    for p in psutil.process_iter(["name"]):
        if p.info["name"] and any(k in p.info["name"].lower() for k in ("ollama", "llama-server")):
            try:
                total += p.memory_info().rss
            except psutil.Error:
                pass
    return round(total / 1e6)


def investigate(record_id, **overrides):
    cfg = {**DEFAULTS, **overrides}
    safe_model = re.sub(r"[^a-zA-Z0-9]+", "-", cfg["model"])
    investigation_id = f"rec{record_id}-{safe_model}-{datetime.now().strftime('%Y%m%d-%H%M%S')}"
    folder = TRACE_DIR / cfg["trace_subdir"]
    trace = Trace(investigation_id, folder)
    trace.log("investigation_start", record_id=record_id, config=cfg, required_tools=REQUIRED_TOOLS,
              code_version=CODE_VERSION,
              rerun_command=f"python agent/harness.py --rerun {trace.path.relative_to(ROOT).as_posix()}")

    system = SYSTEM_PROMPT
    if cfg["variant"] != "normal":
        system += (f"\nCall explain_prediction at most {cfg['max_explain_calls']} time(s) and "
                   f"retrieve_knowledge at most {cfg['max_knowledge_calls']} time(s).")
    final_prompt = FINAL_PROMPT
    if cfg["max_claims_per_section"]:
        final_prompt += f"\n- Keep it short: at most {cfg['max_claims_per_section']} claims per section, one sentence each."
    messages = [{"role": "system", "content": system},
                {"role": "user", "content": f"Investigate connection record {record_id}. Is it an attack?"}]
    start = time.perf_counter()
    totals = {"llm_calls": 0, "tool_calls": 0, "failed_tool_calls": 0, "budget_refused_calls": 0,
              "prompt_tokens": 0, "output_tokens": 0, "final_output_tokens": None}
    evidence = {}            # evidence_id -> {"call_id", "tool", "item"}
    succeeded = set()
    reminders = 0
    last_missing = None      # missing required tools at the last reminder
    knowledge_calls = 0
    explain_calls = 0
    stop_reason = None
    peak_ollama_mb = 0
    last_output_tokens = 0

    def budget_left():
        if time.perf_counter() - start > cfg["max_seconds"]:
            return "time budget used up"
        if totals["llm_calls"] >= cfg["max_llm_calls"]:
            return "LLM call budget used up"
        if totals["prompt_tokens"] + totals["output_tokens"] >= cfg["max_total_tokens"]:
            return "token budget used up"
        return None

    def llm(msgs, **kw):
        nonlocal peak_ollama_mb, last_output_tokens
        t0 = time.perf_counter()
        reply = chat(cfg, msgs, **kw)
        totals["llm_calls"] += 1
        totals["prompt_tokens"] += reply.get("prompt_eval_count", 0)
        totals["output_tokens"] += reply.get("eval_count", 0)
        last_output_tokens = reply.get("eval_count", 0)
        peak_ollama_mb = max(peak_ollama_mb, ollama_memory_mb())
        trace.log("llm_call", n=totals["llm_calls"], duration_s=round(time.perf_counter() - t0, 3),
                  prompt_tokens=reply.get("prompt_eval_count"), output_tokens=reply.get("eval_count"),
                  done_reason=reply.get("done_reason"),
                  tool_calls=[c["function"]["name"] for c in reply["message"].get("tool_calls") or []],
                  content=reply["message"].get("content", ""))
        if (reply.get("prompt_eval_count") or 0) + cfg["num_predict"] >= cfg["num_ctx"]:
            trace.log("context_near_limit", prompt_tokens=reply.get("prompt_eval_count"),
                      num_predict=cfg["num_predict"], num_ctx=cfg["num_ctx"])
        if reply.get("done_reason") == "length":
            raise OutputCutOff("output cut off at num_predict")
        return reply["message"]

    # ---- phase 1: the model chooses tools ----
    while True:
        stop_reason = budget_left()
        if stop_reason:
            break
        try:
            msg = llm(messages)
        except OutputCutOff:  # recoverable: ask for a shorter reply and try again (counts against the budget)
            trace.log("output_cut_off", phase="tools")
            messages.append({"role": "user", "content": "Your last reply was too long and was cut off. "
                             "Call tools with short arguments, or reply with a short summary."})
            continue
        except Exception as e:  # Ollama down or timed out
            trace.log("llm_error", error=str(e))
            stop_reason = f"LLM error: {e}"
            break
        messages.append(msg)
        calls = msg.get("tool_calls") or []
        if not calls:
            missing = [t for t in REQUIRED_TOOLS if t not in succeeded]
            # a reminder counts only if no new required tool succeeded since the last one
            progress = last_missing is not None and len(missing) < last_missing
            if missing and (progress or reminders < cfg["max_reminders"]):
                if not progress:
                    reminders += 1
                last_missing = len(missing)
                hint = (" with a short query about this traffic (for example its service or connection state)"
                        if missing[0] == "retrieve_knowledge" else f" for record {record_id}")
                note = f"Before concluding, call {missing[0]} now{hint}."
                trace.log("harness_reminder", missing_tools=missing, counted=not progress)
                messages.append({"role": "user", "content": note})
                continue
            break
        for call in calls:
            name = call["function"]["name"]
            args = call["function"].get("arguments") or {}
            if isinstance(args, str):
                try:
                    args = json.loads(args)
                except json.JSONDecodeError:
                    args = {"_unparsed": args}
            if totals["tool_calls"] >= cfg["max_tool_calls"]:
                stop_reason = "tool call budget used up"
                break
            totals["tool_calls"] += 1
            call_id = f"C{totals['tool_calls']}"
            t0 = time.perf_counter()
            started = now()
            try:
                if name not in tools.TOOLS:
                    raise tools.ToolError(f"unknown tool {name!r}")
                if name in cfg["disabled_tools"]:
                    raise tools.ToolError(f"{name} is unavailable (diagnostic tool-failure run)")
                if name == "retrieve_knowledge" and knowledge_calls >= cfg["max_knowledge_calls"]:
                    raise BudgetRefused("knowledge search limit reached; use the passages you already have")
                if name == "retrieve_knowledge":
                    knowledge_calls += 1
                if name == "explain_prediction" and explain_calls >= cfg["max_explain_calls"]:
                    raise BudgetRefused("explanation limit reached; use the explanations you already have")
                if name == "explain_prediction":
                    explain_calls += 1
                result = tools.TOOLS[name](**args)
                ids = []
                for item in result["items"]:
                    eid = f"E{len(evidence) + 1}"
                    item["evidence_id"] = eid
                    evidence[eid] = {"call_id": call_id, "tool": name, "item": item}
                    ids.append(eid)
                succeeded.add(name)
                status, payload = "ok", result
            except BudgetRefused as e:  # refused by the harness, not a tool failure
                totals["budget_refused_calls"] += 1
                status, payload, ids = "budget_refused", {"error": str(e)}, []
            except (tools.ToolError, TypeError) as e:
                totals["failed_tool_calls"] += 1
                status, payload, ids = "error", {"error": str(e)}, []
            trace.log("tool_call", call_id=call_id, tool=name, arguments=args, start_time=started,
                      duration_s=round(time.perf_counter() - t0, 4), status=status, evidence_ids=ids, result=payload)
            messages.append({"role": "tool", "tool_name": name,
                             "content": json.dumps({"call_id": call_id, "status": status, **payload},
                                                   separators=(",", ":"), default=str)})
        if stop_reason:
            break

    # ---- phase 2: structured final assessment ----
    missing = [t for t in REQUIRED_TOOLS if t not in succeeded]
    status = "complete" if not missing and not (stop_reason and stop_reason.startswith("LLM error")) else "incomplete"
    assessment = None
    if not (stop_reason and stop_reason.startswith("LLM error")):
        messages.append({"role": "user", "content": final_prompt})
        for attempt in range(2):
            try:
                text = llm(messages, use_tools=False, schema=ASSESSMENT_SCHEMA).get("content", "")
                totals["final_output_tokens"] = last_output_tokens
                assessment = json.loads(text)
                break
            except (json.JSONDecodeError, Exception) as e:
                trace.log("final_format_error", attempt=attempt + 1, error=str(e))
                # at temperature 0 the same input gives the same output, so the retry must change the prompt
                messages.append({"role": "user", "content": "Your answer was cut off or was not valid JSON. "
                                 "Write it again, shorter: at most 3 evidence IDs per claim, no repeated IDs."})
    if assessment is None:
        status = "incomplete"
        assessment = {"decision": "insufficient_evidence", "attack_class": "unknown", "severity": "none",
                      "assessment_confidence": "low", "summary": "The model did not produce a valid assessment.",
                      "observed_behaviour": [], "model_evidence": [], "security_interpretation": [],
                      "alternative_explanations": [], "conflicting_evidence": [],
                      "missing_context": ["no valid final answer"], "human_review": True,
                      "recommended_response": ["escalate to a human analyst"]}
    agent_decision = {"decision": assessment.get("decision"), "attack_class": assessment.get("attack_class")}
    if missing:  # an investigation without every required tool cannot conclude
        assessment["missing_context"] = assessment.get("missing_context", []) + [f"required tools not completed: {missing}"]
        assessment["decision"], assessment["attack_class"] = "insufficient_evidence", "unknown"
        assessment["human_review"] = True

    # the detector's own output, copied by the harness, kept separate from the agent's confidence
    detector = next((e["item"] for e in evidence.values() if e["item"]["kind"] == "prediction"), None)
    assessment = {"investigation_id": investigation_id, "case_id": record_id, "record_id": record_id,
                  "model": cfg["model"], "code_version": CODE_VERSION, "status": status, "stop_reason": stop_reason,
                  "caching": "none",
                  "run_type": "diagnostic" if cfg["disabled_tools"] else "standard",
                  "disabled_tools": cfg["disabled_tools"], "agent_decision_before_harness_rules": agent_decision,
                  "detector_output": None if detector is None else {
                      "evidence_id": detector["evidence_id"], "model_id": detector["model_id"],
                      "predicted_class": detector["predicted_class"], "scores": detector["scores"],
                      "uncertain": detector["uncertain"]},
                  **assessment}
    trace.log("final_assessment", assessment=assessment)

    validation = validate_trace(trace.path)
    totals.update(wall_time_s=round(time.perf_counter() - start, 2), peak_ollama_memory_mb=peak_ollama_mb,
                  ollama_model_size_mb=ollama_model_size_mb(cfg["model"]),
                  harness_memory_mb=round(psutil.Process().memory_info().rss / 1e6))
    trace.log("investigation_end", status=status, totals=totals)
    (folder / f"{investigation_id}.assessment.json").write_text(json.dumps(assessment, indent=2))
    (folder / f"{investigation_id}.report.md").write_text(incident_report(assessment, validation, evidence), encoding="utf-8")
    return assessment, validation, totals, trace.path


STATE_CODES = {"S0", "S1", "SF", "REJ", "S2", "S3", "RSTO", "RSTR", "RSTOS0", "RSTRH", "SH", "SHR", "OTH"}


def value_mismatches(text, record, detector=None):
    """Values a text states for this connection that differ from the record (conn_state, history, port, proto).

    A heuristic: it only looks at explicit forms such as "conn_state REJ", "history Sr", "port 21", "proto tcp",
    and a state code written next to the protocol, e.g. "(tcp, REJ".
    """
    found = []
    def check(field, said, actual):
        if said is not None and str(said) != str(actual):
            found.append({"field": field, "text_says": said, "record_has": actual})
    for m in re.finditer(r"\b(?:conn_state|connection state|state)\W+(?:is\W+|of\W+|=\W*)?([A-Z][A-Z0-9]{1,5})\b", text):
        if m.group(1) in STATE_CODES:
            check("conn_state", m.group(1), record.get("conn_state"))
    for m in re.finditer(r"\b(?:tcp|udp|icmp)\W{1,3}([A-Z][A-Z0-9]{1,5})\b", text):
        if m.group(1) in STATE_CODES:
            check("conn_state", m.group(1), record.get("conn_state"))
    for m in re.finditer(r"\bhistory\W+(?:is\W+|string\W+|of\W+|=\W*)?['\"`]?([A-Za-z^]{1,20})\b", text):
        if m.group(1).lower() not in {"is", "string", "of", "shows", "field", "the", "a", "includes", "contains"}:
            check("history", m.group(1), record.get("history"))
    for m in re.finditer(r"\b(?:dst_port|destination port|port)\W+(?:is\W+|of\W+|=\W*)?(\d{1,5})\b", text, re.I):
        check("dst_port", int(m.group(1)), record.get("dst_port"))
    for m in re.finditer(r"\b(?:proto|protocol)\W+(?:is\W+|=\W*)?(tcp|udp|icmp)\b", text, re.I):
        check("proto", m.group(1).lower(), record.get("proto"))
    if detector:
        if re.search(r"\b(?:detector|prediction|model)\W+(?:\w+\W+){0,3}(?:was|is|flagged as|marked)\W+uncertain\b", text, re.I):
            check("detector_uncertain", True, detector.get("uncertain"))
        for m in re.finditer(r"\b(?:detector|model)\W+(?:\w+\W+){0,2}(?:predicted|classified (?:it|this|the connection)? ?as|"
                             r"says)\W+(?:an?\W+)?(benign|bruteforce|brute force|dos|probe)\b", text, re.I):
            said = m.group(1).lower().replace("brute force", "bruteforce")
            check("detector_predicted_class", said, detector.get("predicted_class"))
    return found


def claimed_position(claim, feature):
    """'above' / 'below' / 'within' as the claim says it about one feature, or None.

    Looks only at the clause that names the feature (split on sentence ends, ; and "and").
    """
    for clause in re.split(r"\.\s|;|\band\b", claim.lower()):
        if not re.search(rf"\b{re.escape(feature.lower())}\b", clause):
            continue
        if re.search(r"\babove\b|\bhigher\b|\bmore than\b|\blarger\b|\bexceeds?\b", clause):
            return "above"
        if re.search(r"\bbelow\b|\blower\b|\bless than\b|\bsmaller\b", clause):
            return "below"
        if re.search(r"\bwithin\b|\b(typical|normal) (benign )?range\b|\bconsistent with (typical |normal )?benign\b", clause):
            return "within"
    return None


def validate_trace(path):
    """Checks that the required tools ran and every cited evidence ID exists in the trace."""
    rows = [json.loads(l) for l in Path(path).read_text(encoding="utf-8").splitlines() if l.strip()]
    evidence_ids = {e for r in rows if r["event"] == "tool_call" and r["status"] == "ok" for e in r["evidence_ids"]}
    succeeded = {r["tool"] for r in rows if r["event"] == "tool_call" and r["status"] == "ok"}
    final = next((r["assessment"] for r in rows if r["event"] == "final_assessment"), None)
    findings = all_claims(final)
    # a passage_id (K-...) of a passage returned in THIS investigation resolves to that passage's evidence ID
    alias = {r["result"]["items"][i].get("passage_id"): e for r in rows if r["event"] == "tool_call" and r["status"] == "ok"
             for i, e in enumerate(r["evidence_ids"]) if r["result"]["items"][i].get("passage_id")}
    aliased = sorted({e for f in findings for e in f.get("evidence_ids", []) if e in alias})
    findings = [dict(f, evidence_ids=[alias.get(e, e) for e in f.get("evidence_ids", [])]) for f in findings]
    cited = [e for f in findings for e in f.get("evidence_ids", [])]
    unknown_ids = sorted({e for e in cited if e not in evidence_ids})
    items = {e: it for r in rows if r["event"] == "tool_call" and r["status"] == "ok"
             for e, it in zip(r["evidence_ids"], r["result"]["items"])}
    # project notes and caveats are our own analysis, so they cannot be a claim's only support
    external = {e for e, it in items.items() if it.get("kind") != "project_caveat"
                and (it.get("kind") != "passage" or it.get("source_type") == "external")}
    tool_of = {e: r["tool"] for r in rows if r["event"] == "tool_call" and r["status"] == "ok" for e in r["evidence_ids"]}
    # a finding needs at least one cited ID that exists and is not a project note
    unsupported = [f["claim"] for f in findings if not any(e in external for e in f.get("evidence_ids", []))]
    project_note_citations = sorted({e for e in cited if e in items and e not in external})
    # a claim that names a feature and calls it within/above/below normal must agree with inspect_traffic
    positions = {it["feature"]: (e, it["position"]) for e, it in items.items() if it.get("position")}
    contradicted = []
    for f in findings:
        for feature, (e, pos) in positions.items():
            said = claimed_position(f["claim"], feature)
            if said and not pos.startswith(said):
                contradicted.append({"claim": f["claim"], "evidence_id": e, "tool_says": pos})
    # stated values (conn_state, history, port, proto) must match the investigated record
    record = {}
    for it in items.values():
        if it.get("kind") == "record":
            record.update(it["fields"])
        elif it.get("kind") == "benign_comparison":
            record[it["feature"]] = it["value"]
    texts = [c["claim"] for c in findings] + ([final.get("summary", "")] if final else [])
    detector = next((it for it in items.values() if it.get("kind") == "prediction"), None)
    mismatches = [dict(m, text=t) for t in texts for m in value_mismatches(t, record, detector)] if record else []
    explained = {it.get("target_class") for it in items.values() if it.get("kind") == "feature_contribution"}
    checks = {
        "has_final_assessment": final is not None,
        "required_tools_succeeded": all(t in succeeded for t in REQUIRED_TOOLS),
        "all_cited_ids_exist": not unknown_ids,
        "every_finding_supported": not unsupported,
        "no_contradicted_claims": not contradicted,
        "has_findings": bool(findings) or (final or {}).get("decision") == "insufficient_evidence",
        # each section must cite at least one result from its own tool
        "sections_cite_right_tool": final is not None and (final.get("decision") == "insufficient_evidence" or all(
            any(tool_of.get(alias.get(e, e)) == tool for c in final.get(sec, []) for e in c.get("evidence_ids", []))
            for sec, tool in CLAIM_SECTIONS.items())),
        "severity_consistent": final is not None and (
            (final["decision"] != "benign" or final["severity"] in ("none", "low"))
            and (final["decision"] != "attack" or final["severity"] != "none")
            and (final["decision"] != "insufficient_evidence" or final["severity"] != "high" or bool(final.get("human_review")))),
        "decision_matches_class": final is not None and (
            final["decision"] == "insufficient_evidence"
            or (final["decision"] == "attack" and final["attack_class"] in ("bruteforce", "dos", "probe"))
            or (final["decision"] == "benign" and final["attack_class"] == "benign")),
    }
    # heuristic, so it is a warning for the manual audit and does not make an investigation invalid
    warnings = {"stated_values_match_record": not mismatches,
                "predicted_class_explained": detector is None or detector["predicted_class"] in explained}
    result = {"valid": all(checks.values()), "checks": checks, "warnings": warnings,
              "missing_tools": [t for t in REQUIRED_TOOLS if t not in succeeded],
              "unknown_evidence_ids": unknown_ids, "unsupported_claims": unsupported,
              "contradicted_claims": contradicted, "project_note_citations": project_note_citations,
              "value_mismatches": mismatches, "passage_ids_cited_instead_of_evidence_ids": aliased,
              "evidence_ids_cited": len(set(cited)), "evidence_ids_available": len(evidence_ids),
              "unsupported_claim_rate": round(len(unsupported) / len(findings), 3) if findings else None}
    with open(path, "a", encoding="utf-8") as f:
        f.write(json.dumps({"investigation_id": rows[0]["investigation_id"], "event": "validation",
                            "timestamp": now(), **result}) + "\n")
    return result


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--record", type=int)
    ap.add_argument("--model")
    ap.add_argument("--rerun", help="trace file whose record and settings to reuse")
    ap.add_argument("--validate", help="trace file to validate again")
    ap.add_argument("--trace-subdir", help="folder under traces/ (default: dev)")
    a = ap.parse_args()
    if a.validate:
        print(json.dumps(validate_trace(a.validate), indent=2))
        return
    if a.rerun:
        first = json.loads(Path(a.rerun).read_text(encoding="utf-8").splitlines()[0])
        record, cfg = first["record_id"], first["config"]
        old = first.get("code_version", "unknown")
        if old != CODE_VERSION:
            print(f"WARNING: trace was made with code version {old}, this is {CODE_VERSION}; "
                  "a different result may come from code changes, not only the model.", flush=True)
    elif a.record is not None:
        record, cfg = a.record, ({"model": a.model} if a.model else {})
        if a.trace_subdir:
            cfg["trace_subdir"] = a.trace_subdir
    else:
        ap.error("give --record, --rerun or --validate")
    assessment, validation, totals, path = investigate(record, **cfg)
    print(json.dumps(assessment, indent=2))
    print("validation:", json.dumps(validation, indent=2))
    print("totals:", json.dumps(totals))
    print("trace:", path)


if __name__ == "__main__":
    main()
