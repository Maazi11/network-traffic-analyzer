#!/usr/bin/env python3
"""Generate data/sample-capture.pcap: 40 minutes of synthetic office traffic
with five embedded scenarios. Deterministic (fixed seed) and openable in Wireshark.

Hosts reuse the story from the other portfolio projects: WS-FIN-07 (10.0.1.31)
is compromised and talks to 198.51.100.200. External addresses are RFC 5737
documentation ranges; payloads of "TLS" sessions are random bytes; credentials
are fake.

Scenarios
  S1  SYN port scan        203.0.113.50 -> 10.0.2.10 (ports 1-1024, 120 probes)
  S2  C2 beaconing         10.0.1.31 -> 198.51.100.200:80 GET /gate.php every ~60 s
  S3  DNS tunnelling       10.0.1.31 -> 10.0.0.53 TXT queries for <hex>.exfil-tunnel.example
  S4  Cleartext creds      FTP USER/PASS 10.0.1.45 -> 10.0.2.20; HTTP Basic 10.0.1.46 -> 10.0.2.30
  S5  Bulk exfiltration    10.0.1.31 -> 203.0.113.80:443, ~1.2 MB out
"""
from __future__ import annotations

import random
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
from pcapscan.pcap import Writer, dns_query  # noqa: E402

OUT = Path(__file__).resolve().parents[1] / "data" / "sample-capture.pcap"
T0 = 1796288400.0  # 2026-12-03 09:00:00 UTC
rng = random.Random(7)
events: list[tuple[float, tuple]] = []


def at(t: float, kind: str, *args) -> None:
    events.append((T0 + t, (kind, *args)))


def session(t, client, cport, server, sport, request=b"", response=b"", rtt=0.02, chunks_out=None):
    """Three-way handshake, optional request/response, FIN/ACK teardown."""
    at(t, "tcp", client, cport, server, sport, "S")
    at(t + rtt, "tcp", server, sport, client, cport, "SA")
    at(t + 2 * rtt, "tcp", client, cport, server, sport, "A")
    t += 3 * rtt
    for chunk in (chunks_out or ([request] if request else [])):
        at(t, "tcp", client, cport, server, sport, "PA", chunk)
        t += 0.004
    if response:
        for i in range(0, len(response), 1400):
            at(t + rtt, "tcp", server, sport, client, cport, "PA", response[i:i + 1400])
            t += 0.002
    at(t + 2 * rtt, "tcp", client, cport, server, sport, "FA")
    at(t + 3 * rtt, "tcp", server, sport, client, cport, "FA")
    at(t + 4 * rtt, "tcp", client, cport, server, sport, "A")


def eport():
    return rng.randint(49152, 65000)


def build() -> None:
    # ---- benign background ---------------------------------------------------
    names = ["www.contoso.com", "outlook.office365.com", "intranet.northwindtraders.com", "update.microsoft.com", "www.bbc.co.uk",
             "fonts.googleapis.com", "teams.microsoft.com", "www.tu-ilmenau.de"]
    for i in range(140):
        client = rng.choice(["10.0.1.31", "10.0.1.32", "10.0.1.33", "10.0.1.45"])
        at(rng.uniform(0, 2400), "udp", client, eport(), "10.0.0.53", 53, dns_query(rng.randint(1, 65535), rng.choice(names)))
    for i in range(45):  # web browsing: irregular timing, download-heavy
        client = rng.choice(["10.0.1.32", "10.0.1.33", "10.0.1.31"])
        server = rng.choice(["192.0.2.10", "192.0.2.11", "192.0.2.12"])
        session(rng.uniform(0, 2380), client, eport(), server, 443, bytes(rng.getrandbits(8) for _ in range(500)),
                bytes(rng.getrandbits(8) for _ in range(rng.randint(3000, 30000))))
    for i in range(20):  # NTP
        at(rng.uniform(0, 2400), "udp", rng.choice(["10.0.1.31", "10.0.1.32"]), 123, "10.0.0.1", 123, b"\x23" + bytes(47))
    for i in range(12):  # internal SMB file access (internal -> internal, never "exfil")
        session(rng.uniform(0, 2380), "10.0.1.33", eport(), "10.0.2.5", 445, bytes(300), bytes(rng.getrandbits(8) for _ in range(20000)))

    # ---- S1 port scan -------------------------------------------------------
    ports = rng.sample(range(1, 1025), 120)
    for i, port in enumerate(ports):
        t = 300 + i * 0.15
        sp = eport()
        at(t, "tcp", "203.0.113.50", sp, "10.0.2.10", port, "S")
        if port in (22, 80, 443):
            at(t + 0.01, "tcp", "10.0.2.10", port, "203.0.113.50", sp, "SA")
            at(t + 0.02, "tcp", "203.0.113.50", sp, "10.0.2.10", port, "R")
        else:
            at(t + 0.01, "tcp", "10.0.2.10", port, "203.0.113.50", sp, "RA")
    for port in (22, 80, 443):  # make sure the open ports are in the probe set
        if port not in ports:
            t = 300 + len(ports) * 0.15
            sp = eport()
            at(t, "tcp", "203.0.113.50", sp, "10.0.2.10", port, "S")
            at(t + 0.01, "tcp", "10.0.2.10", port, "203.0.113.50", sp, "SA")
            at(t + 0.02, "tcp", "203.0.113.50", sp, "10.0.2.10", port, "R")

    # ---- S2 beaconing --------------------------------------------------------
    t = 720.0
    for i in range(25):
        req = (b"GET /gate.php?id=WS-FIN-07&s=" + str(i).encode() + b" HTTP/1.1\r\nHost: 198.51.100.200\r\n"
               b"User-Agent: Mozilla/4.0 (compatible; MSIE 7.0; Windows NT 6.1)\r\nAccept: */*\r\n\r\n")
        session(t, "10.0.1.31", eport(), "198.51.100.200", 80, req, b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\nidle")
        t += 60 + rng.uniform(-3, 3)

    # ---- S3 DNS tunnelling ---------------------------------------------------
    secret = bytes(rng.getrandbits(8) for _ in range(1100))
    for i in range(0, len(secret), 28):
        label = secret[i:i + 28].hex()          # 56 hex chars per label
        at(1500 + i / 28 * 2.5, "udp", "10.0.1.31", eport(), "10.0.0.53", 53,
           dns_query(rng.randint(1, 65535), f"{label}.{i // 28}.exfil-tunnel.example", qtype=16))

    # ---- S4 cleartext credentials -----------------------------------------
    session(900, "10.0.1.45", eport(), "10.0.2.20", 21, chunks_out=[b"USER backup_svc\r\n", b"PASS Winter2026!\r\n", b"RETR payroll.csv\r\n"],
            response=b"220 FTP ready\r\n331 Password required\r\n230 Logged in\r\n")
    session(1100, "10.0.1.46", eport(), "10.0.2.30", 80,
            b"GET /admin/ HTTP/1.1\r\nHost: printer-mgmt.corp.local\r\nAuthorization: Basic YWRtaW46UHJpbnRlcjEyMyE=\r\n\r\n",
            b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")

    # ---- S5 exfiltration ---------------------------------------------------
    chunks = [bytes(rng.getrandbits(8) for _ in range(1400)) for _ in range(860)]
    session(2100, "10.0.1.31", eport(), "203.0.113.80", 443, chunks_out=chunks, response=bytes(rng.getrandbits(8) for _ in range(3000)))


def main() -> None:
    build()
    events.sort(key=lambda e: e[0])
    OUT.parent.mkdir(exist_ok=True)
    with Writer(OUT) as w:
        for ts, (kind, *args) in events:
            getattr(w, kind)(ts, *args)
    print(f"wrote {len(events)} packets to {OUT} ({OUT.stat().st_size / 1e6:.2f} MB)")


if __name__ == "__main__":
    main()
