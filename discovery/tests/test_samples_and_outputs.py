"""End-to-end: sample repos vs hand-written ground truth, CBOM schema validity, CLI behaviour."""
import json

import pytest
from cyclonedx.schema import SchemaVersion
from cyclonedx.validation.json import JsonStrictValidator

from conftest import GROUND_TRUTH, SAMPLES
from quantumguard_discovery.cbom import to_cbom
from quantumguard_discovery.cli import EXIT_POLICY_VIOLATION, main
from quantumguard_discovery.engine import scan
from quantumguard_discovery.evaluate import evaluate

SAMPLE_NAMES = ["payments-gateway-java", "kyc-service-python", "crypto-commons-java", "ledger-service-java"]


@pytest.mark.parametrize("name", SAMPLE_NAMES)
def test_sample_matches_ground_truth(name):
    report = scan(SAMPLES / name)
    truth = json.loads((GROUND_TRUTH / f"{name}.json").read_text())
    result = evaluate(report, truth, SAMPLES / name)
    assert result.false_negatives == [] and result.false_positives == [], json.dumps(result.to_dict(), indent=1)
    assert result.true_positives == len(truth["expected"])


@pytest.mark.parametrize("name", SAMPLE_NAMES)
@pytest.mark.parametrize("include_tests", [False, True])
def test_cbom_is_valid_cyclonedx_1_6(name, include_tests):
    bom = to_cbom(scan(SAMPLES / name), include_tests=include_tests)
    assert JsonStrictValidator(SchemaVersion.V1_6).validate_str(json.dumps(bom)) is None


def test_cbom_content():
    bom = to_cbom(scan(SAMPLES / "payments-gateway-java"))
    names = {c["name"] for c in bom["components"]}
    assert {"RSA-2048", "ML-DSA-65", "EC-secp256r1", "RS256"} <= names
    assert "RSA-1024" not in names                     # test-only usage excluded by default
    ml_dsa = next(c for c in bom["components"] if c["name"] == "ML-DSA-65")
    assert ml_dsa["cryptoProperties"]["algorithmProperties"]["nistQuantumSecurityLevel"] == 3
    rsa = next(c for c in bom["components"] if c["name"] == "RSA-2048")
    assert rsa["cryptoProperties"]["algorithmProperties"]["nistQuantumSecurityLevel"] == 0
    props = {p["name"]: p["value"] for p in bom["metadata"]["properties"]}
    assert props["quantumguard:unresolvedFindingsExcluded"] == "1"


def test_cli_ci_gate(capsys):
    assert main(["scan", str(SAMPLES / "kyc-service-python"), "--fail-on-quantum-vulnerable"]) == EXIT_POLICY_VIOLATION
    assert "quantum-vulnerable in main code" in capsys.readouterr().out


def test_cli_rejects_missing_path(capsys):
    assert main(["scan", "/nonexistent/path"]) == 2


def test_cli_json_output(tmp_path):
    out = tmp_path / "r.json"
    assert main(["scan", str(SAMPLES / "kyc-service-python"), "--format", "json", "-o", str(out)]) == 0
    data = json.loads(out.read_text())
    assert data["summary"]["needs_review"] >= 3
    assert data["errors"][0]["path"] == "kyc/scripts/half_written.py"


def test_finding_ids_are_stable():
    a = [f.id for f in scan(SAMPLES / "payments-gateway-java").findings]
    b = [f.id for f in scan(SAMPLES / "payments-gateway-java").findings]
    assert a == b and len(set(a)) == len(a)


def test_cli_writes_report_and_cbom_from_one_scan(tmp_path):
    rep, bom = tmp_path / "r.json", tmp_path / "b.json"
    assert main(["scan", str(SAMPLES / "kyc-service-python"), "--format", "json", "-o", str(rep),
                 "--cbom-out", str(bom)]) == 0
    assert json.loads(rep.read_text())["findings"]
    assert json.loads(bom.read_text())["bomFormat"] == "CycloneDX"


def test_jdk_named_groups_property_in_config(repo):
    r = repo({"src/main/resources/application.properties": "jdk.tls.namedGroups=X25519MLKEM768,x25519\n"})
    got = sorted((f.raw_algorithm, f.quantum_status.value) for f in r.findings if f.usage_kind.value == "CONFIGURATION")
    assert got == [("X25519MLKEM768", "PQC_STANDARD"), ("x25519", "QUANTUM_VULNERABLE")]
