from pathlib import Path

import pytest
from app.findings.normalize import ReportError, fingerprint, parse
from app.integrations.scope import OutOfScope, ScopeGuard, guard_from_state
from app.simulator.seed import build_seed

FX = Path(__file__).resolve().parents[2] / "lab" / "fixtures"


def test_parse_nuclei_fixture():
    items = parse("nuclei-jsonl", (FX / "nuclei.jsonl").read_text())
    assert len(items) == 3 and items[0]["rule_id"] == "nuclei:exposed-admin-panel" and items[0]["cvss"] == 5.3


def test_parse_greenbone_fixture_maps_log_to_info():
    items = parse("greenbone-xml", (FX / "greenbone_report.xml").read_text())
    assert [i["severity"] for i in items] == ["high", "info"]


def test_parse_cloudfortress_keeps_unknown_epss():
    items = parse("cloudfortress-v1", (FX / "cloudfortress_v1.json").read_text())
    assert items[0]["epss"] == 0.42 and items[1]["epss"] is None and items[1]["kev"] is None


def test_xml_entity_rejected():
    with pytest.raises(ReportError):
        parse("greenbone-xml", '<!DOCTYPE x [<!ENTITY e SYSTEM "file:///etc/passwd">]><report>&e;</report>')


@pytest.mark.parametrize("fmt,text", [("nuclei-jsonl", "{not json"), ("nuclei-jsonl", '{"host":"x"}'),
                                      ("greenbone-xml", "<report><results><result><host>h</host></result></results></report>"),
                                      ("cloudfortress-v1", '{"schema":"other","findings":[]}'), ("pdf", "x")])
def test_malformed_reports_rejected(fmt, text):
    with pytest.raises(ReportError):
        parse(fmt, text)


def test_invalid_severity_rejected():
    with pytest.raises(ReportError):
        parse("nuclei-jsonl", '{"template-id":"t","info":{"name":"n","severity":"apocalyptic"},"host":"h"}')


def test_fingerprint_stable_and_location_sensitive():
    assert fingerprint("A", "r", " X ") == fingerprint("A", "r", "x") != fingerprint("A", "r", "y")


def guard():
    return guard_from_state(build_seed())


def test_scope_allows_lab_host():
    assert guard().validate("https://hr-portal.lab.internal/login")["ips"] == ["10.20.0.19"]


@pytest.mark.parametrize("target", ["https://example.com", "203.0.113.10", "http://127.0.0.1:8000", "http://169.254.169.254/latest",
                                    "file:///etc/passwd", "http://user:pw@hr-portal.lab.internal/", "assess-scanner-01.lab.internal",
                                    "10.20.0.99"])
def test_scope_rejects(target):
    with pytest.raises(OutOfScope):
        guard().validate(target)


def test_dns_rebinding_rejected():
    g = ScopeGuard({"evil.lab.internal": "10.20.0.5"}, resolver=lambda h: ["10.20.0.5", "127.0.0.1"])
    with pytest.raises(OutOfScope):
        g.validate("evil.lab.internal")


def test_redirect_out_of_scope_rejected():
    with pytest.raises(OutOfScope):
        guard().check_redirect("https://hr-portal.lab.internal/", "https://attacker.example/")


def test_rate_limit_enforced():
    g = guard_from_state(build_seed(), rate_per_min=2)
    g.validate("hr-portal.lab.internal")
    g.validate("hr-portal.lab.internal")
    with pytest.raises(OutOfScope):
        g.validate("hr-portal.lab.internal")
