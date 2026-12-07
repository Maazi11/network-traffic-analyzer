"""Traffic statistics and detections. Each finding includes a Wireshark display
filter so the analyst can jump straight to the packets."""
from __future__ import annotations

import base64
import ipaddress
import math
import re
import statistics
from collections import Counter, defaultdict
from dataclasses import asdict, dataclass, field
from typing import Any

from .pcap import DNS_TYPES, Packet, parse_dns_question

SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3}


@dataclass
class Settings:
    internal: list[str] = field(default_factory=lambda: ["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"])
    scan_ports: int = 50            # distinct destination ports
    scan_window: float = 60.0       # seconds
    beacon_min: int = 8             # connections
    beacon_max_cv: float = 0.15     # coefficient of variation of intervals
    dns_min_queries: int = 15       # unique subdomains per base domain
    dns_min_label: int = 30         # average longest-label length
    exfil_bytes: int = 1_000_000    # outbound bytes to one external host
    exfil_ratio: float = 10.0       # sent / received


@dataclass
class Finding:
    id: str
    title: str
    severity: str
    mitre: list[str]
    src: str
    dst: str
    summary: str
    wireshark: str
    evidence: dict[str, Any] = field(default_factory=dict)
    first_seen: float = 0.0


def _internal(ip: str, nets: list[ipaddress.IPv4Network]) -> bool:
    a = ipaddress.ip_address(ip)
    return any(a in n for n in nets)


def _entropy(s: str) -> float:
    c = Counter(s)
    return -sum(v / len(s) * math.log2(v / len(s)) for v in c.values()) if s else 0.0


def base_domain(name: str) -> str:
    parts = name.split(".")
    return ".".join(parts[-2:]) if len(parts) >= 2 else name


# ----------------------------------------------------------------------------- statistics
def summary(packets: list[Packet]) -> dict[str, Any]:
    if not packets:
        return {"packets": 0, "bytes": 0}
    talkers: Counter = Counter()
    conversations: Counter = Counter()
    protocols: Counter = Counter()
    ports: Counter = Counter()
    for p in packets:
        talkers[p.src] += p.length
        conversations[tuple(sorted((p.src, p.dst)))] += p.length
        protocols[_app_proto(p)] += 1
        if p.proto in ("tcp", "udp"):
            ports[f"{p.proto}/{min(p.sport, p.dport)}"] += 1
    start, end = packets[0].ts, packets[-1].ts
    return {"packets": len(packets), "bytes": sum(p.length for p in packets), "start": start, "end": end, "duration_s": round(end - start, 1),
            "hosts": len({p.src for p in packets} | {p.dst for p in packets}),
            "top_talkers": [{"ip": ip, "bytes": b} for ip, b in talkers.most_common(8)],
            "top_conversations": [{"a": a, "b": b, "bytes": n} for (a, b), n in conversations.most_common(8)],
            "protocols": dict(protocols.most_common()), "top_ports": dict(ports.most_common(10))}


def _app_proto(p: Packet) -> str:
    ports = {p.sport, p.dport}
    for port, name in ((53, "DNS"), (80, "HTTP"), (443, "TLS/HTTPS"), (21, "FTP"), (22, "SSH"), (123, "NTP"), (445, "SMB"), (3389, "RDP")):
        if port in ports:
            return name
    return p.proto.upper()


def dns_queries(packets: list[Packet]) -> list[dict[str, Any]]:
    out = []
    for p in packets:
        if p.proto == "udp" and p.dport == 53:
            q = parse_dns_question(p.payload)
            if q and not q[2]:
                out.append({"ts": p.ts, "client": p.src, "name": q[0], "type": DNS_TYPES.get(q[1], str(q[1]))})
    return out


def http_requests(packets: list[Packet]) -> list[dict[str, Any]]:
    out = []
    for p in packets:
        if p.proto == "tcp" and p.payload[:8].split(b" ")[0] in (b"GET", b"POST", b"PUT", b"HEAD"):
            head = p.payload.split(b"\r\n\r\n", 1)[0].decode("latin-1", errors="replace").split("\r\n")
            method, uri = (head[0].split(" ") + ["", ""])[:2]
            headers = {k.strip().lower(): v.strip() for k, _, v in (h.partition(":") for h in head[1:])}
            out.append({"ts": p.ts, "client": p.src, "server": p.dst, "port": p.dport, "method": method, "uri": uri,
                        "host": headers.get("host", ""), "user_agent": headers.get("user-agent", "")})
    return out


# ----------------------------------------------------------------------------- detections
def detect_port_scan(packets: list[Packet], s: Settings) -> list[Finding]:
    syns: dict[tuple[str, str], list[tuple[float, int]]] = defaultdict(list)
    for p in packets:
        if p.proto == "tcp" and p.flags == "S":
            syns[(p.src, p.dst)].append((p.ts, p.dport))
    findings = []
    for (src, dst), hits in syns.items():
        hits.sort()
        left = 0
        for right in range(len(hits)):
            while hits[right][0] - hits[left][0] > s.scan_window:
                left += 1
            ports = {port for _, port in hits[left:right + 1]}
            if len(ports) >= s.scan_ports:
                all_ports = sorted({port for _, port in hits})
                open_ports = sorted({p.sport for p in packets if p.proto == "tcp" and p.src == dst and p.dst == src and p.flags == "SA"})
                findings.append(Finding("NET-SCAN", "TCP SYN port scan", "medium", ["T1046"], src, dst,
                                        f"{src} sent SYNs to {len(all_ports)} ports on {dst} in {hits[-1][0] - hits[0][0]:.0f}s; open: {open_ports or 'none'}",
                                        f"ip.src=={src} && ip.dst=={dst} && tcp.flags.syn==1 && tcp.flags.ack==0",
                                        {"ports_probed": len(all_ports), "open_ports": open_ports}, hits[0][0]))
                break
    return findings


def detect_beaconing(packets: list[Packet], s: Settings) -> list[Finding]:
    nets = [ipaddress.ip_network(n) for n in s.internal]
    starts: dict[tuple[str, str, int], list[float]] = defaultdict(list)
    for p in packets:
        if p.proto == "tcp" and p.flags == "S" and _internal(p.src, nets) and not _internal(p.dst, nets):
            starts[(p.src, p.dst, p.dport)].append(p.ts)
    reqs = http_requests(packets)
    findings = []
    for (src, dst, port), times in starts.items():
        if len(times) < s.beacon_min:
            continue
        gaps = [b - a for a, b in zip(times, times[1:])]
        mean = statistics.mean(gaps)
        cv = statistics.pstdev(gaps) / mean if mean else 1.0
        if cv <= s.beacon_max_cv:
            uris = Counter(f"{r['host']}{r['uri']}" for r in reqs if r["client"] == src and r["server"] == dst)
            ua = next((r["user_agent"] for r in reqs if r["client"] == src and r["server"] == dst), "")
            findings.append(Finding("NET-BEACON", "Periodic beaconing to external host (possible C2)", "high", ["T1071.001"], src, dst,
                                    f"{len(times)} connections to {dst}:{port} every {mean:.1f}s (jitter CV {cv:.2f})" + (f"; requests {', '.join(list(uris)[:2])}" if uris else ""),
                                    f"ip.src=={src} && ip.dst=={dst} && tcp.flags.syn==1 && tcp.flags.ack==0",
                                    {"connections": len(times), "mean_interval_s": round(mean, 2), "cv": round(cv, 3), "intervals": [round(g, 2) for g in gaps],
                                     "user_agent": ua, "uris": dict(uris)}, times[0]))
    return findings


def detect_dns_tunnel(packets: list[Packet], s: Settings) -> list[Finding]:
    by_domain: dict[tuple[str, str], list[dict[str, Any]]] = defaultdict(list)
    for q in dns_queries(packets):
        by_domain[(q["client"], base_domain(q["name"]))].append(q)
    findings = []
    for (client, dom), qs in by_domain.items():
        subs = {q["name"][: -len(dom) - 1] for q in qs if q["name"] != dom}
        if len(subs) < s.dns_min_queries:
            continue
        longest = [max(sub.split("."), key=len) for sub in subs]
        avg_len = statistics.mean(len(x) for x in longest)
        avg_ent = statistics.mean(_entropy(x) for x in longest)
        if avg_len >= s.dns_min_label and avg_ent >= 3.5:
            types = Counter(q["type"] for q in qs)
            payload_bytes = sum(len(sub) for sub in subs)
            findings.append(Finding("NET-DNSTUNNEL", "DNS tunnelling / exfiltration over DNS", "high", ["T1071.004", "T1048.003"], client, dom,
                                    f"{len(subs)} unique high-entropy subdomains of {dom} (avg label {avg_len:.0f} chars, entropy {avg_ent:.2f}); types {dict(types)}; ~{payload_bytes} bytes encoded",
                                    f'dns.qry.name contains "{dom}" && ip.src=={client}',
                                    {"unique_subdomains": len(subs), "avg_label_len": round(avg_len, 1), "avg_entropy": round(avg_ent, 2),
                                     "sample": sorted(subs)[:3]}, qs[0]["ts"]))
    return findings


def detect_cleartext_credentials(packets: list[Packet], s: Settings) -> list[Finding]:
    findings: dict[tuple[str, str, str], Finding] = {}
    ftp_user: dict[tuple[str, str], str] = {}
    for p in packets:
        if p.proto != "tcp" or not p.payload:
            continue
        text = p.payload.decode("latin-1", errors="replace")
        if p.dport == 21:
            m = re.match(r"USER (\S+)", text)
            if m:
                ftp_user[(p.src, p.dst)] = m.group(1)
            if text.startswith("PASS ") and (p.src, p.dst, "ftp") not in findings:
                user = ftp_user.get((p.src, p.dst), "?")
                findings[(p.src, p.dst, "ftp")] = Finding("NET-CLEARTEXT-FTP", "Credentials sent in cleartext (FTP)", "high", ["T1040", "T1552"], p.src, p.dst,
                                                           f"FTP login for user '{user}' from {p.src} to {p.dst} (password visible on the wire, not shown here)",
                                                           f"ftp.request.command == \"PASS\" && ip.dst=={p.dst}", {"user": user, "protocol": "FTP"}, p.ts)
        m = re.search(r"\r\nAuthorization: Basic ([A-Za-z0-9+/=]+)", text, re.I)
        if m and (p.src, p.dst, "http") not in findings:
            try:
                user = base64.b64decode(m.group(1)).decode("latin-1").split(":", 1)[0]
            except Exception:
                user = "?"
            findings[(p.src, p.dst, "http")] = Finding("NET-CLEARTEXT-HTTP", "HTTP Basic authentication over plain HTTP", "high", ["T1040", "T1552"], p.src, p.dst,
                                                        f"Basic auth for user '{user}' from {p.src} to {p.dst}:{p.dport} (base64, trivially decoded; password not shown)",
                                                        f"http.authorization && ip.dst=={p.dst}", {"user": user, "protocol": "HTTP"}, p.ts)
    return list(findings.values())


def detect_exfiltration(packets: list[Packet], s: Settings) -> list[Finding]:
    nets = [ipaddress.ip_network(n) for n in s.internal]
    out_b: Counter = Counter()
    in_b: Counter = Counter()
    first: dict[tuple[str, str], float] = {}
    for p in packets:
        si, di = _internal(p.src, nets), _internal(p.dst, nets)
        if si and not di:
            out_b[(p.src, p.dst)] += len(p.payload)
            first.setdefault((p.src, p.dst), p.ts)
        elif di and not si:
            in_b[(p.dst, p.src)] += len(p.payload)
    findings = []
    for key, sent in out_b.items():
        recv = in_b.get(key, 0)
        ratio = sent / max(recv, 1)
        if sent >= s.exfil_bytes and ratio >= s.exfil_ratio:
            src, dst = key
            findings.append(Finding("NET-EXFIL", "Large outbound transfer to external host", "high", ["T1041", "T1048"], src, dst,
                                    f"{src} sent {sent / 1e6:.2f} MB to {dst} and received {recv / 1e3:.1f} kB (ratio {ratio:.0f}:1)",
                                    f"ip.src=={src} && ip.dst=={dst}", {"bytes_out": sent, "bytes_in": recv, "ratio": round(ratio, 1)}, first[key]))
    return findings


DETECTORS = [detect_port_scan, detect_beaconing, detect_dns_tunnel, detect_cleartext_credentials, detect_exfiltration]


def analyse(packets: list[Packet], settings: Settings | None = None) -> dict[str, Any]:
    s = settings or Settings()
    packets = sorted(packets, key=lambda p: p.ts)
    findings = [f for d in DETECTORS for f in d(packets, s)]
    findings.sort(key=lambda f: (SEVERITY_ORDER[f.severity], f.first_seen))
    return {"summary": summary(packets), "findings": findings, "dns": dns_queries(packets), "http": http_requests(packets)}


def finding_dicts(findings: list[Finding]) -> list[dict[str, Any]]:
    return [asdict(f) for f in findings]
