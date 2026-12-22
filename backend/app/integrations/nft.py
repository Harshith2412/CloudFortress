"""Generate an nftables ruleset for the isolated lab from the declarative zone policy.
Output is text only; it is never applied to the host. Validate with `nft -c -f <file>` inside a lab VM."""
from __future__ import annotations

ZONE_CIDR = {"user": "10.10.0.0/16", "app": "10.20.0.0/16", "db": "10.30.0.0/16", "mgmt": "10.50.0.0/16",
             "assess": "10.60.0.0/16", "dmz": "10.70.0.0/16", "vpn": "10.40.0.0/24"}


def render(rules: list[dict], table: str = "cf_lab") -> str:
    out = [f"table inet {table} {{", "  chain forward {", "    type filter hook forward priority 0; policy drop;",
           "    ct state established,related accept"]
    for r in rules:
        if r["action"] == "deny" and r["src"] == "*" and r["dst"] == "*":
            continue  # represented by policy drop
        parts = []
        if r["src"] != "*":
            if r["src"] not in ZONE_CIDR:
                continue  # non-lab zones (e.g. internet) are implicitly dropped
            parts.append(f"ip saddr {ZONE_CIDR[r['src']]}")
        if r["dst"] != "*":
            if r["dst"] not in ZONE_CIDR:
                continue
            parts.append(f"ip daddr {ZONE_CIDR[r['dst']]}")
        if r["port"] != "*":
            parts.append(f"tcp dport {int(r['port'])}")
        verdict = "accept" if r["action"] == "allow" else "drop"
        out.append(f"    {' '.join(parts)} {verdict} comment \"{r['id']}\"")
    out += ["  }", "}"]
    return "\n".join(out) + "\n"
