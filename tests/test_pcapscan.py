import json
import struct
from pathlib import Path

import pytest

from pcapscan import analysis, cli, pcap, report

ROOT = Path(__file__).resolve().parents[1]
SAMPLE = ROOT / "data" / "sample-capture.pcap"
PACKETS = pcap.read(SAMPLE)
RESULT = analysis.analyse(PACKETS)
IDS = {f.id: f for f in RESULT["findings"]}


# ------------------------------------------------------------------ pcap reader / writer
def test_roundtrip_tcp_udp(tmp_path):
    path = tmp_path / "t.pcap"
    with pcap.Writer(path) as w:
        w.tcp(100.5, "10.0.0.1", 50000, "203.0.113.9", 80, "PA", b"GET / HTTP/1.1\r\n\r\n")
        w.udp(101.0, "10.0.0.1", 5353, "10.0.0.53", 53, pcap.dns_query(7, "a.example.com", 16))
    p1, p2 = pcap.read(path)
    assert (p1.src, p1.dst, p1.proto, p1.sport, p1.dport, p1.flags) == ("10.0.0.1", "203.0.113.9", "tcp", 50000, 80, "PA")
    assert p1.payload.startswith(b"GET /") and p1.ts == pytest.approx(100.5)
    assert pcap.parse_dns_question(p2.payload) == ("a.example.com", 16, False)


def test_ip_and_tcp_checksums_are_valid(tmp_path):
    path = tmp_path / "c.pcap"
    with pcap.Writer(path) as w:
        w.tcp(1.0, "10.0.0.1", 1234, "10.0.0.2", 22, "S")
    frame = path.read_bytes()[24 + 16:]
    ip = frame[14:34]
    assert pcap._checksum(ip) == 0                                   # header checksum verifies to zero
    tcp = frame[34:]
    pseudo = bytes([10, 0, 0, 1, 10, 0, 0, 2, 0, 6]) + struct.pack("!H", len(tcp))
    assert pcap._checksum(pseudo + tcp) == 0


def test_rejects_non_pcap(tmp_path):
    bad = tmp_path / "x.pcap"
    bad.write_bytes(b"\x0a\x0d\x0d\x0a" + b"\0" * 40)                 # pcapng magic
    with pytest.raises(pcap.PcapError, match="pcapng"):
        pcap.read(bad)
    (tmp_path / "short.pcap").write_bytes(b"\xd4\xc3")
    with pytest.raises(pcap.PcapError):
        pcap.read(tmp_path / "short.pcap")


def test_dns_parser_rejects_garbage():
    assert pcap.parse_dns_question(b"\x00" * 5) is None
    assert pcap.parse_dns_question(b"\x00\x01\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\xc0\x0c\x00\x01\x00\x01") is None  # pointer in question


# ------------------------------------------------------------------ sample capture
def test_sample_summary():
    s = RESULT["summary"]
    assert s["packets"] == 2691 and s["hosts"] == 17
    assert {"DNS", "HTTP", "TLS/HTTPS", "FTP", "SMB", "NTP"} <= set(s["protocols"])


def test_all_six_scenarios_detected_and_nothing_else():
    assert set(IDS) == {"NET-SCAN", "NET-BEACON", "NET-DNSTUNNEL", "NET-CLEARTEXT-FTP", "NET-CLEARTEXT-HTTP", "NET-EXFIL"}


def test_port_scan_details():
    f = IDS["NET-SCAN"]
    assert (f.src, f.dst) == ("203.0.113.50", "10.0.2.10") and f.evidence["open_ports"] == [22, 80, 443]
    assert f.evidence["ports_probed"] >= 120


def test_beacon_details():
    f = IDS["NET-BEACON"]
    assert f.dst == "198.51.100.200" and f.evidence["connections"] == 25
    assert 57 < f.evidence["mean_interval_s"] < 63 and f.evidence["cv"] < 0.1
    assert "MSIE 7.0" in f.evidence["user_agent"]


def test_dns_tunnel_details():
    f = IDS["NET-DNSTUNNEL"]
    assert f.dst == "exfil-tunnel.example" and f.evidence["unique_subdomains"] == 40 and f.evidence["avg_entropy"] > 3.5


def test_credentials_reported_without_passwords():
    assert IDS["NET-CLEARTEXT-FTP"].evidence["user"] == "backup_svc"
    assert IDS["NET-CLEARTEXT-HTTP"].evidence["user"] == "admin"
    blob = json.dumps(analysis.finding_dicts(RESULT["findings"]))
    assert "Winter2026!" not in blob and "Printer123!" not in blob


def test_exfil_details_and_internal_smb_ignored():
    f = IDS["NET-EXFIL"]
    assert f.dst == "203.0.113.80" and f.evidence["bytes_out"] > 1_000_000
    assert not any(x.dst == "10.0.2.5" for x in RESULT["findings"])


def test_benign_browsing_not_flagged_as_beacon():
    browsing = {"192.0.2.10", "192.0.2.11", "192.0.2.12"}
    assert not any(f.dst in browsing for f in RESULT["findings"])


def test_thresholds_are_configurable():
    strict = analysis.Settings(beacon_min=30, scan_ports=500, exfil_bytes=10_000_000)
    ids = {f.id for f in analysis.analyse(PACKETS, strict)["findings"]}
    assert not ids & {"NET-BEACON", "NET-SCAN", "NET-EXFIL"}


def test_irregular_connections_are_not_beacons(tmp_path):
    path = tmp_path / "irr.pcap"
    times = [0, 5, 70, 75, 300, 302, 900, 960, 1500, 1501]
    with pcap.Writer(path) as w:
        for t in times:
            w.tcp(t, "10.0.0.5", 50000 + t, "203.0.113.7", 443, "S")
    assert analysis.detect_beaconing(pcap.read(path), analysis.Settings()) == []


def test_http_and_dns_extraction():
    assert any(r["uri"].startswith("/gate.php") and r["host"] == "198.51.100.200" for r in RESULT["http"])
    assert any(q["name"] == "www.contoso.com" and q["type"] == "A" for q in RESULT["dns"])


# ------------------------------------------------------------------ reports and CLI
def test_reports(tmp_path):
    md = report.to_markdown(RESULT, "sample")
    assert "tcp.flags.syn==1" in md and "T1071.004" in md
    html = report.to_html(RESULT, PACKETS, "<b>x</b>")
    assert "<b>x</b>" not in html and "&lt;b&gt;x&lt;/b&gt;" in html
    try:
        import matplotlib.pyplot  # noqa: F401
    except ImportError:          # e.g. NumPy blocked by Windows Application Control: charts are skipped, report still works
        assert "data:image/png;base64," not in html
    else:
        assert "data:image/png;base64," in html
    data = json.loads(report.to_json(RESULT, "sample"))
    assert len(data["findings"]) == 6


def test_cli(tmp_path, capsys):
    assert cli.main(["analyze", str(SAMPLE), "--out", str(tmp_path)]) == 0
    assert {p.name for p in tmp_path.iterdir()} == {"report.html", "report.md", "findings.json"}
    out = capsys.readouterr().out
    assert "NET-BEACON" in out and "wireshark:" in out
    assert cli.main(["analyze", str(SAMPLE), "--out", str(tmp_path), "--fail-on", "high"]) == 2
    assert cli.main(["analyze", str(tmp_path / "missing.pcap"), "--out", str(tmp_path)]) == 1


def test_generator_is_deterministic(tmp_path):
    import subprocess
    import sys
    gen = ROOT / "scripts" / "generate_pcap.py"
    code = gen.read_text().replace('OUT = Path(__file__).resolve().parents[1] / "data" / "sample-capture.pcap"', f'OUT = Path(r"{tmp_path / "g.pcap"}")')
    script = tmp_path / "gen.py"
    script.write_text(code.replace("Path(__file__).resolve().parents[1] / \"src\"", f'Path(r"{ROOT / "src"}")'))
    subprocess.run([sys.executable, str(script)], check=True, capture_output=True)
    assert (tmp_path / "g.pcap").read_bytes() == SAMPLE.read_bytes()
