"""Run: python tests/test_validator.py"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "agent"))
from harness import claimed_position, value_mismatches  # noqa: E402

CASES = [
    ("src_pkts is above the typical benign range", "src_pkts", "above"),
    ("duration is below the typical benign range", "duration", "below"),
    ("dst_bytes is within the typical benign range", "dst_bytes", "within"),
    ("duration 1e-06 is within the typical range for benign traffic", "duration", "within"),
    ("src_pkts is higher than normal, and duration is within the typical range", "src_pkts", "above"),
    ("src_pkts is higher than normal, and duration is within the typical range", "duration", "within"),
    ("The connection duration is 1e-06 seconds, which is within the typical range for benign traffic.", "duration", "within"),
    ("duration is 0.003 s. src_bytes is above the typical benign range", "duration", None),
    ("the detector predicted probe", "duration", None),
]
failed = 0
for claim, feature, want in CASES:
    got = claimed_position(claim, feature)
    ok = got == want
    failed += not ok
    print("OK  " if ok else "FAIL", feature, "->", got, "|", claim)
REC = {"conn_state": "SF", "history": "ShAdDafFTr", "dst_port": 21, "proto": "tcp"}
VALUE_CASES = [
    ("a single rejected SYN connection (tcp, REJ, history Sr)", {"conn_state", "history"}),
    ("The connection uses port 21 (FTP) and its history is ShAdDafFTr", set()),
    ("conn_state SF means normal establishment and termination", set()),
    ("Destination port 22 is a common SSH target", {"dst_port"}),
    ("The detector predicted bruteforce", {"detector_predicted_class"}),
]
DET = {"predicted_class": "benign", "uncertain": False}
VALUE_CASES += [
    ("the detector's prediction is uncertain", {"detector_uncertain"}),
    ("The detector predicted benign with score 0.80", set()),
    ("The detector classified it as probe", {"detector_predicted_class"}),
]
for text, want in VALUE_CASES:
    got = {m["field"] for m in value_mismatches(text, REC, DET)}
    ok = got == want
    failed += not ok
    print("OK  " if ok else "FAIL", sorted(got), "|", text)
print("all passed" if not failed else f"{failed} failed")
sys.exit(failed)
