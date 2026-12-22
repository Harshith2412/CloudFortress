"""Findings normalizer (schema FND-1). Parses scanner outputs into a versioned common schema.

Supported inputs (fixture-tested; live scanners not run in the simulation profile):
  - nuclei JSONL (subset of fields emitted by `nuclei -jsonl`)
  - Greenbone/OpenVAS XML report (subset of GMP <report><results><result> structure)
  - cloudfortress-v1 JSON
XML is parsed with defusedxml; DTD/ENTITY declarations are additionally rejected up front.
"""
from __future__ import annotations

import hashlib
import json
from xml.etree.ElementTree import ParseError

import defusedxml.ElementTree as ET

SCHEMA_VERSION = "FND-1"
MAX_REPORT_BYTES = 5 * 1024 * 1024
VALID_SEV = {"critical", "high", "medium", "low", "info"}


class ReportError(ValueError):
    pass


def fingerprint(asset_id: str, rule_id: str, location: str = "") -> str:
    return hashlib.sha256(f"{asset_id}|{rule_id}|{location.strip().lower()}".encode()).hexdigest()[:32]


def _sev(v: str) -> str:
    v = (v or "").strip().lower()
    v = {"log": "info", "informational": "info", "moderate": "medium"}.get(v, v)
    if v not in VALID_SEV:
        raise ReportError(f"invalid severity {v!r}")
    return v


def _num(v, lo, hi):
    if v in (None, ""):
        return None
    f = float(v)
    if not lo <= f <= hi:
        raise ReportError("numeric field out of range")
    return f


def parse_nuclei(text: str) -> list[dict]:
    out = []
    for n, line in enumerate(text.splitlines(), 1):
        if not line.strip():
            continue
        try:
            r = json.loads(line)
            info = r["info"]
            cls = info.get("classification") or {}
            cve = cls.get("cve-id")
            out.append({"host": r["host"], "rule_id": f"nuclei:{r['template-id']}", "title": info["name"],
                        "severity": _sev(info["severity"]), "location": r.get("matched-at", ""),
                        "cvss": _num(cls.get("cvss-score"), 0, 10), "cve": cve[0] if isinstance(cve, list) and cve else cve,
                        "epss": None, "kev": None, "source": "nuclei", "raw": r})
        except (KeyError, TypeError, json.JSONDecodeError, ValueError) as e:
            raise ReportError(f"nuclei line {n}: {e}") from e
    return out


def parse_greenbone(text: str) -> list[dict]:
    if "<!DOCTYPE" in text.upper() or "<!ENTITY" in text.upper():
        raise ReportError("DTD/ENTITY declarations are not allowed")
    try:
        root = ET.fromstring(text, forbid_dtd=True)
    except (ParseError, ET.DefusedXmlException) as e:
        raise ReportError(f"xml: {e}") from e
    out = []
    for res in root.iter("result"):
        host = (res.findtext("host") or "").strip()
        nvt = res.find("nvt")
        if not host or nvt is None:
            raise ReportError("result missing host or nvt")
        oid = nvt.get("oid")
        threat = res.findtext("threat") or ""
        out.append({"host": host, "rule_id": f"gvm:{oid}", "title": (nvt.findtext("name") or "").strip(),
                    "severity": _sev(threat), "location": res.findtext("port") or "",
                    "cvss": _num(res.findtext("severity"), 0, 10), "cve": None, "epss": None, "kev": None,
                    "source": "greenbone", "raw": {"oid": oid, "port": res.findtext("port"), "threat": threat}})
    return out


def parse_cloudfortress(text: str) -> list[dict]:
    try:
        doc = json.loads(text)
        if doc.get("schema") != "cloudfortress-v1":
            raise ReportError("schema must be cloudfortress-v1")
        out = []
        for f in doc["findings"]:
            out.append({"host": f["host"], "rule_id": f["rule_id"], "title": f["title"], "severity": _sev(f["severity"]),
                        "location": f.get("location", ""), "cvss": _num(f.get("cvss"), 0, 10),
                        "epss": _num(f.get("epss"), 0, 1), "kev": f.get("kev"), "cve": f.get("cve"),
                        "enrichment_source": f.get("enrichment_source"), "source": f.get("source", "cloudfortress"), "raw": f})
        return out
    except (KeyError, TypeError, json.JSONDecodeError) as e:
        raise ReportError(str(e)) from e


PARSERS = {"nuclei-jsonl": parse_nuclei, "greenbone-xml": parse_greenbone, "cloudfortress-v1": parse_cloudfortress}


def parse(fmt: str, text: str) -> list[dict]:
    if fmt not in PARSERS:
        raise ReportError(f"unsupported format {fmt}")
    if len(text.encode()) > MAX_REPORT_BYTES:
        raise ReportError("report too large")
    for f in (p := PARSERS[fmt](text)):
        if f.get("enrichment_source") is None and (f.get("epss") is not None or f.get("kev") is not None):
            f["enrichment_source"] = None  # kept explicit; VUL-08 flags this
    return p
