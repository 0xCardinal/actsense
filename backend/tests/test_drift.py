import copy

from drift import carry_archive, compare


def _analysis(issues_by_node, id_="a2", nodes_extra=()):
    nodes = [{"id": node_id, "type": "workflow", "metadata": {"path": f".github/workflows/{node_id}"}, "issues": issues}
             for node_id, issues in issues_by_node.items()]
    nodes += [{"id": n, "type": "workflow", "metadata": {}, "issues": []} for n in nodes_extra]
    return {"id": id_, "timestamp": f"t-{id_}", "graph": {"nodes": nodes}}


def _i(fp, severity="high"):
    return {"fingerprint": fp, "type": "t", "severity": severity, "message": fp}


def test_classifies_new_persistent_changed_fixed_and_deleted():
    before = _analysis({"ci.yml": [_i("same"), _i("rerated", "critical"), _i("gone")], "old.yml": [_i("file-gone")]}, "a1")
    after = _analysis({"ci.yml": [_i("same"), _i("rerated", "medium"), _i("fresh")]}, "a2")
    drift = compare(before, after)
    assert drift["against"] == "a1"
    assert drift["counts"] == {"new": 1, "persistent": 1, "severity_changed": 1, "fixed": 2}
    assert drift["severity_changed"] == [{"fingerprint": "rerated", "type": "t", "from": "critical", "to": "medium"}]
    statuses = {f["fingerprint"]: f["status"] for f in drift["fixed"]}
    assert statuses == {"gone": "fixed", "file-gone": "deleted"}
    tags = {i["fingerprint"]: i["drift"] for n in after["graph"]["nodes"] for i in n["issues"]}
    assert tags == {"same": "persistent", "rerated": "severity_changed", "fresh": "new"}


def test_first_scan_has_no_drift_tags():
    after = _analysis({"ci.yml": [_i("x")]})
    drift = compare(None, after)
    assert drift["against"] is None and drift["counts"]["new"] == 0
    assert "drift" not in after["graph"]["nodes"][0]["issues"][0]


def test_archive_accumulates_and_drops_findings_that_come_back():
    first = _analysis({"ci.yml": [_i("a"), _i("b")]}, "a1")
    second = _analysis({"ci.yml": [_i("a")]}, "a2")
    second["archived"] = carry_archive(first, second, compare(first, second))
    assert [a["fingerprint"] for a in second["archived"]] == ["b"]
    assert second["archived"][0]["last_seen_in"] == "a1"
    third = _analysis({"ci.yml": [_i("b")]}, "a3")
    archived = carry_archive(second, third, compare(second, third))
    assert [a["fingerprint"] for a in archived] == ["a"]


def test_compare_does_not_touch_previous():
    before = _analysis({"ci.yml": [_i("x")]}, "a1")
    snapshot = copy.deepcopy(before)
    compare(before, _analysis({"ci.yml": []}))
    assert before == snapshot
