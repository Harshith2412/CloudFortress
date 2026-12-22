import pytest
from app.risk.model import SLA_DAYS, score, sort_key


def test_documented_example_high_internal():
    s = score("high", 4, "app")  # 7.5 * 1.0 * 1.0 + 0
    assert s["score"] == 7.5 and s["priority"] == "P2" and s["components"]["confidence"] == "partial"


def test_cvss_overrides_severity_proxy():
    assert score("high", 3, "app", cvss=9.8)["components"]["base_source"] == "cvss"


def test_kev_bonus_and_cap():
    s = score("critical", 5, "dmz", kev=True)
    assert s["score"] == 10.0 and s["components"]["exploit_basis"] == "kev"


def test_epss_bonus_proportional():
    assert score("medium", 3, "app", epss=0.5)["components"]["exploit_bonus"] == 1.0


def test_missing_exploitability_stays_unknown():
    s = score("high", 3, "app")
    assert set(s["components"]["unknown_inputs"]) == {"cvss", "epss", "kev"} and s["components"]["exploit_bonus"] == 0.0


def test_criticality_changes_priority():
    assert score("high", 1, "app")["priority"] == "P3" and score("high", 5, "dmz")["priority"] == "P1"


def test_assess_zone_reduces_exposure():
    assert score("high", 3, "assess")["score"] < score("high", 3, "app")["score"]


@pytest.mark.parametrize("kw", [{"severity": "bogus"}, {"criticality": 0}, {"cvss": 11.0}, {"epss": 1.5}])
def test_invalid_inputs_rejected(kw):
    args = {"severity": "high", "criticality": 3, "zone": "app", **kw}
    with pytest.raises(ValueError):
        score(**args)


def test_tie_break_order():
    items = [{"id": "b", "score": 7.0, "kev": False, "criticality": 5, "first_seen": "2"},
             {"id": "a", "score": 7.0, "kev": True, "criticality": 1, "first_seen": "3"},
             {"id": "c", "score": 9.0, "kev": False, "criticality": 1, "first_seen": "1"}]
    assert [i["id"] for i in sorted(items, key=sort_key)] == ["c", "a", "b"]


def test_sla_table():
    assert SLA_DAYS == {"P1": 7, "P2": 30, "P3": 90, "P4": 180}
