import json

from quantumguard_agent.audit import AuditLog, verify


def _log(tmp_path):
    log = AuditLog(tmp_path)
    log.record("alice", "a", {"x": 1}, {"out": log.evidence("hello")})
    log.record("agent", "b", {"y": 2})
    log.record("bob", "c")
    return log


def test_intact_chain_verifies_and_survives_reopen(tmp_path):
    log = _log(tmp_path)
    assert verify(tmp_path) == (True, 3, None)
    AuditLog(tmp_path).record("carol", "d")          # appending after reopen continues the chain
    assert verify(tmp_path) == (True, 4, None)
    assert log.read_evidence(log.events()[0]["evidence"]["out"]) == b"hello"


def test_edited_deleted_or_reordered_events_are_detected(tmp_path):
    _log(tmp_path)
    p = tmp_path / "audit.jsonl"
    lines = p.read_text().splitlines()

    p.write_text("\n".join([lines[0], lines[1].replace('"y":2', '"y":3'), lines[2]]) + "\n")
    assert verify(tmp_path)[2] == "event 2: content does not match its hash"

    p.write_text("\n".join([lines[0], lines[2]]) + "\n")
    assert "chain broken" in verify(tmp_path)[2]

    p.write_text("\n".join([lines[1], lines[0], lines[2]]) + "\n")
    assert not verify(tmp_path)[0]

    # rewriting an event AND recomputing its hash still breaks the next event's link
    ev = json.loads(lines[1])
    ev["detail"]["y"] = 99
    ev.pop("hash")
    import hashlib
    ev["hash"] = hashlib.sha256(json.dumps(ev, sort_keys=True, separators=(",", ":")).encode()).hexdigest()
    p.write_text("\n".join([lines[0], json.dumps(ev, sort_keys=True, separators=(",", ":")), lines[2]]) + "\n")
    assert verify(tmp_path)[2] == "event 3: chain broken (prev does not match the previous event)"


def test_modified_evidence_is_detected(tmp_path):
    log = _log(tmp_path)
    digest = log.events()[0]["evidence"]["out"]
    (tmp_path / "evidence" / digest).write_text("goodbye")
    ok, _, problem = verify(tmp_path)
    assert not ok and "was modified" in problem
