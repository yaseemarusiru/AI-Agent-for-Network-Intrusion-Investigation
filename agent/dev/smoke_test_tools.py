"""Quick check: can each local model pick and call the right tool?

Gives each model the agent's 4 tools (dummy versions) and 8 short requests.
A call counts as correct if the model asks for the expected tool with the
expected argument.
Usage: python agent/dev/smoke_test_tools.py qwen2.5:3b qwen2.5:1.5b llama3.2:3b
"""
import json
import sys
import time
import urllib.request

OLLAMA = "http://localhost:11434/api/chat"
OPTIONS = {"temperature": 0, "seed": 42, "num_ctx": 8192}


def tool(name, description, arg, arg_type, arg_desc):
    return {"type": "function", "function": {
        "name": name, "description": description,
        "parameters": {"type": "object", "properties": {arg: {"type": arg_type, "description": arg_desc}}, "required": [arg]}}}


TOOLS = [
    tool("inspect_traffic", "Show the raw fields of one connection record and compare them with typical benign traffic.",
         "record_id", "integer", "ID of the connection record"),
    tool("run_detector", "Run the intrusion detector on one connection record and return its predicted class and scores.",
         "record_id", "integer", "ID of the connection record"),
    tool("explain_prediction", "Explain which features drove the detector's prediction for one connection record (SHAP).",
         "record_id", "integer", "ID of the connection record"),
    tool("retrieve_knowledge", "Search the local security knowledge base (MITRE ATT&CK, papers) and return relevant passages.",
         "query", "string", "What to search for"),
]

# (request, expected tool, expected argument: a record id, or a word the search query must contain)
REQUESTS = [
    ("Run the detector on connection record 1042. Is it an attack?", "run_detector", 1042),
    ("What does the detector predict for record 77?", "run_detector", 77),
    ("Show me the raw traffic fields of record 503218.", "inspect_traffic", 503218),
    ("Which features made the detector flag record 9? Explain the prediction.", "explain_prediction", 9),
    ("What does MITRE ATT&CK say about port scans?", "retrieve_knowledge", "scan"),
    ("Look up background knowledge on SSH brute force attacks.", "retrieve_knowledge", "brute"),
    ("Record 31337 had an alert. Use the detector to classify it.", "run_detector", 31337),
    ("Compare connection 2024 with normal benign traffic.", "inspect_traffic", 2024),
]


def ask(model, text):
    body = {"model": model, "stream": False, "options": OPTIONS, "tools": TOOLS, "messages": [
        {"role": "system", "content": "You are a network security analyst. Use the available tools."},
        {"role": "user", "content": text}]}
    req = urllib.request.Request(OLLAMA, data=json.dumps(body).encode(), headers={"Content-Type": "application/json"})
    start = time.perf_counter()
    with urllib.request.urlopen(req, timeout=300) as r:
        reply = json.load(r)
    return reply, time.perf_counter() - start


def check(reply, want_tool, want_arg):
    calls = reply.get("message", {}).get("tool_calls") or []
    if not calls:
        return False, "no tool call: " + (reply.get("message", {}).get("content") or "")[:60].replace("\n", " ")
    fn = calls[0]["function"]
    args = fn.get("arguments") or {}
    if isinstance(args, str):
        args = json.loads(args)
    if fn.get("name") != want_tool:
        return False, f"{fn.get('name')}({args})"
    if isinstance(want_arg, int):
        ok = str(args.get("record_id")) == str(want_arg)
    else:
        ok = want_arg in str(args.get("query", "")).lower()
    return ok, f"{fn.get('name')}({args})"


results = []
for model in sys.argv[1:]:
    ask(model, "hello")  # warm-up: loads the model, not counted
    for text, want_tool, want_arg in REQUESTS:
        reply, secs = ask(model, text)
        ok, got = check(reply, want_tool, want_arg)
        results.append({"model": model, "request": text, "expected_tool": want_tool, "correct": ok, "got": got,
                        "seconds": round(secs, 2), "prompt_tokens": reply.get("prompt_eval_count"),
                        "output_tokens": reply.get("eval_count")})
        print(f"{model:14} {'OK  ' if ok else 'FAIL'} {secs:5.1f}s  want {want_tool:18} got {got}")

print()
for model in sys.argv[1:]:
    rows = [r for r in results if r["model"] == model]
    print(f"{model:14} correct {sum(r['correct'] for r in rows)}/{len(rows)}, "
          f"mean {sum(r['seconds'] for r in rows) / len(rows):.1f}s per call")

with open("artifacts/dev/smoke_test_tools.json", "w") as f:
    json.dump({"options": OPTIONS, "results": results}, f, indent=2)
