"""Unit tests for the ML package. Tiny hand-made inputs exercise mechanics only; evaluation lives in reports/."""
import json
from pathlib import Path

import numpy as np
import pytest

from quantumguard_ml.features import label_group, mask_strings, site_from_source, to_text, words
from quantumguard_ml.suggest import Suggester, annotate_report
from quantumguard_ml.train import cross_validate, make_pipeline


def test_algorithm_literals_are_masked_but_other_strings_kept():
    assert "<ALG>" in mask_strings('Cipher.getInstance("RSA/ECB/PKCS1Padding", "BC")')
    assert "RSA" not in mask_strings('x = "SHA256withRSA"')
    assert "BC" in mask_strings('Cipher.getInstance("AES", "BC")')


def test_words_split_identifiers():
    assert words("KeyPairGenerator RSA_KEY_SIZE 2048") == ["key", "pair", "generator", "rsa", "key", "size", "2048"]


def test_call_site_literal_never_reaches_features():
    lines = ["import java.security.KeyPairGenerator;", "class A {", " void f() {",
             '  KeyPairGenerator g = KeyPairGenerator.getInstance("EC");', "  g.initialize(256);", " }", "}"]
    site = site_from_source("java", "KeyPairGenerator.getInstance", "src/A.java", "A.f", lines, 4)
    text = to_text(site)
    assert "call:<alg>" in text and " ec " not in f" {text} "
    assert "ctx:256" in text and "imp:key" in text


def test_label_groups():
    assert label_group("ECDSA") == label_group("X25519") == "ECC"
    assert label_group("SHA-1") == "HASH_LEGACY" and label_group("ML-DSA") == "PQC"
    assert label_group(None) is None


def _toy_rows():
    rows = []
    for i in range(30):
        for lab, word in (("RSA", "rsa"), ("SYM_MODERN", "gcm"), ("HASH_MODERN", "digest")):
            site = {"language": "java", "api": "X.getInstance", "path": f"r{i}/A.java", "symbol": "A.f",
                    "call_line": f"x = X.getInstance(alg) // {word}", "window": [f"{word} thing {i % 3}"],
                    "imports": []}
            rows.append({"repo": f"repo{i % 6}", "label": lab, "api": "X.getInstance", "language": "java",
                         "site": site, "text": to_text(__import__("quantumguard_ml.features").features.Site(**site))})
    return rows


def test_cross_validation_is_grouped_and_beats_baseline_on_separable_toy_data():
    cv = cross_validate(_toy_rows(), n_splits=3)
    assert cv["repos"] == 6
    assert cv["model"]["accuracy"] == 1.0
    assert cv["baseline_api_prior"]["accuracy"] < 0.5   # one API, three classes: the prior cannot separate them


@pytest.fixture
def toy_model(tmp_path):
    import joblib
    rows = _toy_rows()
    model = make_pipeline(1.0).fit([r["text"] for r in rows], np.array([r["label"] for r in rows]))
    path = tmp_path / "m.joblib"
    joblib.dump({"pipeline": model, "meta": {"model_version": "test"}}, path)
    return Suggester(path)


def test_suggestions_never_change_deterministic_fields(tmp_path, toy_model):
    (tmp_path / "A.java").write_text("class A {\n void f(String alg) {\n  Cipher.getInstance(alg); // rsa\n }\n}\n")
    finding = {"id": "QG-000000000001", "rule_id": "java.jca.Cipher", "usage_kind": "ACTIVE_USAGE",
               "resolution": "UNRESOLVED", "language": "java", "api": "Cipher.getInstance", "path": "A.java",
               "line": 3, "quantum_status": "UNKNOWN", "confidence": 0.0}
    before = dict(finding)
    out = annotate_report({"findings": [finding]}, tmp_path, toy_model, min_probability=0.0)
    f = out["findings"][0]
    assert {k: f[k] for k in before} == before
    assert f["ml_suggestion"]["model_version"] == "test"
    assert out["ml"]["candidates"] == 1


def test_report_paths_cannot_escape_the_repository(tmp_path, toy_model):
    outside = tmp_path / "secret.java"
    outside.write_text("Cipher.getInstance(alg);\n")
    repo = tmp_path / "repo"
    repo.mkdir()
    finding = {"rule_id": "java.jca.Cipher", "usage_kind": "ACTIVE_USAGE", "resolution": "UNRESOLVED",
               "language": "java", "api": "Cipher.getInstance", "path": "../secret.java", "line": 1}
    out = annotate_report({"findings": [finding]}, repo, toy_model, min_probability=0.0)
    assert "ml_suggestion" not in out["findings"][0]


def test_resolved_findings_are_not_annotated(tmp_path, toy_model):
    finding = {"rule_id": "java.jca.Cipher", "usage_kind": "ACTIVE_USAGE", "resolution": "LITERAL",
               "language": "java", "api": "Cipher.getInstance", "path": "A.java", "line": 1}
    out = annotate_report({"findings": [finding]}, tmp_path, toy_model)
    assert out["ml"]["candidates"] == 0


def test_api_constraint_removes_impossible_groups_and_renormalises():
    from quantumguard_ml.train import constrain_to_api
    labels = ["HASH_MODERN", "MAC_KDF", "RSA"]
    p = np.array([[0.6, 0.3, 0.1], [0.6, 0.3, 0.1]])
    out = constrain_to_api(p, ["Mac.getInstance", "Unseen.api"], {"Mac.getInstance": ["MAC_KDF"]}, labels)
    assert out[0].tolist() == [0.0, 1.0, 0.0]          # a Mac can't be a plain hash
    assert out[1].tolist() == p[1].tolist()            # unseen API: untouched
