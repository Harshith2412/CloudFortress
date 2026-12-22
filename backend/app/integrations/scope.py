"""Assessment target scope guard. Every outbound assessment/connector target passes through here.

Rules: exact host allowlist from lab inventory; resolved IPs must fall inside lab CIDRs; loopback, link-local,
cloud metadata, multicast and unspecified addresses are always rejected; redirects must stay in scope;
only http/https/tcp schemes; per-target rate limits.
"""
from __future__ import annotations

import ipaddress
import time
from collections.abc import Callable
from urllib.parse import urlsplit

LAB_CIDRS = [ipaddress.ip_network(c) for c in ("10.10.0.0/16", "10.20.0.0/16", "10.30.0.0/16", "10.50.0.0/16",
                                                  "10.60.0.0/16", "10.70.0.0/16", "10.40.0.0/24")]
ALWAYS_DENY = [ipaddress.ip_network(c) for c in ("127.0.0.0/8", "169.254.0.0/16", "0.0.0.0/8", "224.0.0.0/4", "::1/128", "fe80::/10")]


class OutOfScope(ValueError):
    pass


class ScopeGuard:
    def __init__(self, allowed_hosts: dict[str, str], resolver: Callable[[str], list[str]] | None = None,
                 rate_per_min: int = 30):
        self.allowed_hosts = {h.lower(): ip for h, ip in allowed_hosts.items()}
        self.resolver = resolver or (lambda h: [self.allowed_hosts[h]] if h in self.allowed_hosts else [])
        self.rate_per_min = rate_per_min
        self._hits: dict[str, list[float]] = {}

    def check_ip(self, ip: str) -> None:
        try:
            addr = ipaddress.ip_address(ip)
        except ValueError as e:
            raise OutOfScope(f"invalid address {ip!r}") from e
        if any(addr in n for n in ALWAYS_DENY):
            raise OutOfScope(f"{ip} is in an always-denied range")
        if not any(addr in n for n in LAB_CIDRS):
            raise OutOfScope(f"{ip} is outside lab CIDRs")

    def validate(self, target: str) -> dict:
        if "://" in target:
            u = urlsplit(target)
            if u.scheme not in ("http", "https", "tcp"):
                raise OutOfScope(f"scheme {u.scheme} not allowed")
            if u.username or u.password:
                raise OutOfScope("credentials in URL not allowed")
            host = (u.hostname or "").lower()
        else:
            host = target.strip().lower()
        if not host:
            raise OutOfScope("empty host")
        try:
            ipaddress.ip_address(host)
            is_ip = True
        except ValueError:
            is_ip = False
        if is_ip:
            if host not in self.allowed_hosts.values():
                raise OutOfScope(f"{host} not in exact allowlist")
            ips = [host]
        else:
            if host not in self.allowed_hosts:
                raise OutOfScope(f"{host} not in exact allowlist")
            ips = self.resolver(host)
            if not ips:
                raise OutOfScope(f"{host} did not resolve")
        for ip in ips:  # every resolved address must be in scope (DNS-rebinding defence)
            self.check_ip(ip)
        self._rate(host)
        return {"host": host, "ips": ips}

    def check_redirect(self, original: str, location: str) -> dict:
        self.validate(original)
        return self.validate(location)

    def _rate(self, host: str) -> None:
        now = time.monotonic()
        hits = [t for t in self._hits.get(host, []) if now - t < 60]
        if len(hits) >= self.rate_per_min:
            raise OutOfScope(f"rate limit exceeded for {host}")
        hits.append(now)
        self._hits[host] = hits


def guard_from_state(state: dict, **kw) -> ScopeGuard:
    hosts = {}
    for a in state["assets"]:
        if a["zone"] == "assess":
            continue  # scanner hosts are sources, not targets
        hosts[a["hostname"]] = a["ip"]
    return ScopeGuard(hosts, **kw)
