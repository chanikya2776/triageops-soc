from triageops.eval.metrics import LabeledResult, compute_metrics, technique_match, to_markdown


def rows():
    return [
        LabeledResult(1, True, "T1136.001", 8, "true_positive", "T1136.001", 2000),
        LabeledResult(2, True, "T1053.003", 5, "needs_human", "T1053", 3000),
        LabeledResult(3, True, "T1098.004", 9, "benign", "T1098.004", 2500),
        LabeledResult(4, False, None, 8, "benign", None, 1500),
        LabeledResult(5, False, None, 3, "benign", None, 1000),
        LabeledResult(6, False, None, 10, "true_positive", None, 1200),
    ]


def test_technique_match():
    assert technique_match("T1136.001", "T1136.001") == (True, True)
    assert technique_match("T1136", "T1136.001") == (False, True)
    assert technique_match(None, "T1136") == (False, False)


def test_compute_metrics():
    m = compute_metrics(rows(), level_threshold=7)
    assert m["n_attacks"] == 3 and m["n_benign"] == 3
    assert m["agent"]["recall"] == round(2 / 3, 4)
    assert m["agent"]["missed_attacks"] == [3]
    assert m["agent"]["benign_closed_rate"] == round(2 / 3, 4)
    assert m["baseline"]["recall"] == round(2 / 3, 4)
    assert m["baseline"]["benign_closed_rate"] == round(1 / 3, 4)
    assert m["attack_accuracy_exact"] == round(2 / 3, 4)
    assert m["attack_accuracy_parent"] == 1.0
    assert m["median_triage_seconds"] == 1.75
    assert "| Recall" in to_markdown(m)
