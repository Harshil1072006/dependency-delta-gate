"""Dependency Delta Gate."""


import argparse
import json
import sys
from datetime import date
from pathlib import Path


SEVERITY = {"low": 1, "medium": 2, "high": 3, "critical": 4}


def snapshot(rows):
    index = {}
    for row in rows:
        key = (row["package"], row["advisory"])
        require(key not in index and all(key), "duplicate or empty advisory key")
        index[key] = SEVERITY[row["severity"]]
    return index


def policy_gate(doc, previous, current, today):
    """Assign a decision and auditable explanation for every current identity."""
    policy = doc["release_policy"]
    threshold = SEVERITY[policy["block_from"]]
    maximum = policy["max_waiver_days"]
    require(type(maximum) is int and maximum > 0, "max_waiver_days must be positive")
    require(type(policy["block_existing"]) is bool, "block_existing must be a boolean")
    matrix = {}
    ids = set()
    for row in doc["exceptions"]:
        key = (row["package"], row["advisory"])
        ticket, requested, approved = row["ticket"], row["requested_by"], row["approved_by"]
        starts, expires = day(row["signed_on"]), day(row["expires"])
        require(ticket and ticket not in ids, "duplicate or empty exception ticket")
        require(requested and approved and requested != approved, "exception needs independent approval")
        require(0 <= (expires - starts).days <= maximum, "exception exceeds allowable lifetime")
        require(key not in matrix, "multiple exception records for one identity")
        ids.add(ticket)
        matrix[key] = (starts, expires, ticket, SEVERITY[row["maximum_severity"]])
    decisions = []
    for key, severity in sorted(current.items()):
        old = previous.get(key, 0)
        waiver = matrix.get(key)
        applicability = "not_recorded"
        if waiver:
            start, end, _, max_severity = waiver
            applicability = "not_yet_signed" if today < start else "expired" if today > end else "severity_outside_approval" if severity > max_severity else "valid"
        if severity < threshold:
            state, reason = "allow", "below_release_threshold"
        elif applicability == "valid":
            state, reason = "allow", "approved_exception"
        elif severity > old or policy["block_existing"] or applicability in {"expired", "severity_outside_approval"}:
            state, reason = "block", "high_risk_without_applicable_exception"
        else:
            state, reason = "allow", "existing_risk_not_in_release_policy"
        decisions.append({"package": key[0], "advisory": key[1], "decision": state,
                          "reason": reason, "exception_state": applicability,
                          "exception_ticket": waiver[2] if waiver else None})
    return {"decision": "block" if any(x["decision"] == "block" for x in decisions) else "allow",
            "decision_trace": decisions}


def evaluate(doc):
    today = day(doc["as_of"])
    previous = snapshot(doc["previous"])
    current = snapshot(doc["current"])
    if "release_policy" in doc:
        return policy_gate(doc, previous, current, today)
    exemptions = {}
    for row in doc["exceptions"]:
        token = (row["package"], row["advisory"])
        require(row["owner"].strip() and row["reason"].strip(), "exception needs owner and reason")
        require(token not in exemptions, "duplicate exception")
        exemptions[token] = day(row["expires"])
    rows = []
    for key, rank in sorted(current.items()):
        old = previous.get(key, 0)
        accepted = key in exemptions and exemptions[key] >= today
        expired = key in exemptions and not accepted
        status = "new" if not old else "raised" if rank > old else "lowered" if rank < old else "unchanged"
        if status != "unchanged" or expired:
            rows.append({"package": key[0], "advisory": key[1], "status": status,
                         "exception": "active" if accepted else "expired" if expired else "none",
                         "blocks": rank >= 3 and (rank > old or expired) and not accepted})
    return {"decision": "block" if any(r["blocks"] for r in rows) else "allow",
            "changes": rows,
            "resolved": [{"package": a, "advisory": b} for a, b in sorted(previous.keys() - current.keys())]}

def day(value):
    return date.fromisoformat(value)


def require(condition, message):
    if not condition:
        raise ValueError(message)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("input", type=Path, help="Offline JSON input")
    args = parser.parse_args()
    try:
        result = evaluate(json.loads(args.input.read_text(encoding="utf-8")))
    except (ValueError, KeyError, TypeError, OSError, AttributeError, OverflowError) as exc:
        print(f"Invalid input: {exc}", file=sys.stderr)
        return 2
    print(json.dumps(result, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
