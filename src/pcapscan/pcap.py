"""Minimal, dependency-free reader and writer for classic libpcap files.

Supports Ethernet II + IPv4 with TCP, UDP and a DNS question parser. That is
enough to triage most captures; for anything else, open the file in Wireshark.
"""
from __future__ import annotations

import ipaddress
import struct
from dataclasses import dataclass
from pathlib import Path
from typing import BinaryIO, Iterator

MAGIC_US, MAGIC_NS = 0xA1B2C3D4, 0xA1B23C4D
LINKTYPE_ETHERNET = 1
TCP_FLAGS = {"F": 0x01, "S": 0x02, "R": 0x04, "P": 0x08, "A": 0x10, "U": 0x20}


@dataclass
class Packet:
    ts: float
    src: str
    dst: str
    proto: str          # tcp | udp | other
    sport: int
    dport: int
    flags: str          # TCP flags as letters, e.g. "S", "SA", "PA"
    payload: bytes
    length: int         # bytes on the wire

    def has(self, flag: str) -> bool:
        return flag in self.flags


class PcapError(ValueError):
    pass


def _checksum(data: bytes) -> int:
    if len(data) % 2:
        data += b"\0"
    s = sum(struct.unpack(f"!{len(data) // 2}H", data))
    while s >> 16:
        s = (s & 0xFFFF) + (s >> 16)
    return ~s & 0xFFFF


def _flags_to_str(value: int) -> str:
    return "".join(ch for ch, bit in TCP_FLAGS.items() if value & bit)


def parse_frame(ts: float, frame: bytes) -> Packet | None:
    if len(frame) < 34 or struct.unpack("!H", frame[12:14])[0] != 0x0800:
        return None
    ip = frame[14:]
    ihl = (ip[0] & 0x0F) * 4
    total_len = struct.unpack("!H", ip[2:4])[0]
    proto_num = ip[9]
    src, dst = str(ipaddress.IPv4Address(ip[12:16])), str(ipaddress.IPv4Address(ip[16:20]))
    body = ip[ihl:total_len]
    if proto_num == 6 and len(body) >= 20:
        sport, dport = struct.unpack("!HH", body[:4])
        offset = (body[12] >> 4) * 4
        return Packet(ts, src, dst, "tcp", sport, dport, _flags_to_str(body[13]), body[offset:], len(frame))
    if proto_num == 17 and len(body) >= 8:
        sport, dport = struct.unpack("!HH", body[:4])
        return Packet(ts, src, dst, "udp", sport, dport, "", body[8:], len(frame))
    return Packet(ts, src, dst, "other", 0, 0, "", b"", len(frame))


def read(path: str | Path) -> list[Packet]:
    with open(path, "rb") as fh:
        return list(iter_packets(fh))


def iter_packets(fh: BinaryIO) -> Iterator[Packet]:
    header = fh.read(24)
    if len(header) < 24:
        raise PcapError("file too short to be a pcap")
    magic_le = struct.unpack("<I", header[:4])[0]
    magic_be = struct.unpack(">I", header[:4])[0]
    if magic_le in (MAGIC_US, MAGIC_NS):
        endian, magic = "<", magic_le
    elif magic_be in (MAGIC_US, MAGIC_NS):
        endian, magic = ">", magic_be
    else:
        raise PcapError("not a libpcap file (pcapng is not supported: in Wireshark use File > Save As > pcap)")
    linktype = struct.unpack(endian + "I", header[20:24])[0]
    if linktype != LINKTYPE_ETHERNET:
        raise PcapError(f"unsupported link type {linktype} (only Ethernet)")
    divisor = 1e9 if magic == MAGIC_NS else 1e6
    while True:
        rec = fh.read(16)
        if len(rec) < 16:
            return
        sec, frac, incl, _orig = struct.unpack(endian + "IIII", rec)
        frame = fh.read(incl)
        if len(frame) < incl:
            return
        pkt = parse_frame(sec + frac / divisor, frame)
        if pkt:
            yield pkt


# ----------------------------------------------------------------------------- writer (used by the dataset generator and tests)
class Writer:
    def __init__(self, path: str | Path):
        self.fh = open(path, "wb")
        self.fh.write(struct.pack("<IHHiIII", MAGIC_US, 2, 4, 0, 0, 65535, LINKTYPE_ETHERNET))
        self.ip_id = 1

    def close(self) -> None:
        self.fh.close()

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()

    def _frame(self, src: str, dst: str, proto: int, segment: bytes) -> bytes:
        total = 20 + len(segment)
        iphdr = struct.pack("!BBHHHBBH4s4s", 0x45, 0, total, self.ip_id & 0xFFFF, 0x4000, 64, proto, 0,
                            ipaddress.IPv4Address(src).packed, ipaddress.IPv4Address(dst).packed)
        self.ip_id += 1
        iphdr = iphdr[:10] + struct.pack("!H", _checksum(iphdr)) + iphdr[12:]
        mac = lambda ip: b"\x02\x00" + ipaddress.IPv4Address(ip).packed  # noqa: E731 - locally administered MACs
        return mac(dst) + mac(src) + b"\x08\x00" + iphdr + segment

    def _pseudo(self, src: str, dst: str, proto: int, length: int) -> bytes:
        return ipaddress.IPv4Address(src).packed + ipaddress.IPv4Address(dst).packed + struct.pack("!BBH", 0, proto, length)

    def _record(self, ts: float, frame: bytes) -> None:
        sec = int(ts)
        self.fh.write(struct.pack("<IIII", sec, int(round((ts - sec) * 1e6)) % 1_000_000, len(frame), len(frame)) + frame)

    def tcp(self, ts: float, src: str, sport: int, dst: str, dport: int, flags: str, payload: bytes = b"", seq: int = 1, ack: int = 0) -> None:
        bits = sum(TCP_FLAGS[f] for f in flags)
        hdr = struct.pack("!HHIIBBHHH", sport, dport, seq, ack, 5 << 4, bits, 64240, 0, 0)
        csum = _checksum(self._pseudo(src, dst, 6, len(hdr) + len(payload)) + hdr + payload)
        hdr = hdr[:16] + struct.pack("!H", csum) + hdr[18:]
        self._record(ts, self._frame(src, dst, 6, hdr + payload))

    def udp(self, ts: float, src: str, sport: int, dst: str, dport: int, payload: bytes) -> None:
        hdr = struct.pack("!HHHH", sport, dport, 8 + len(payload), 0)
        csum = _checksum(self._pseudo(src, dst, 17, len(hdr) + len(payload)) + hdr + payload) or 0xFFFF
        hdr = hdr[:6] + struct.pack("!H", csum)
        self._record(ts, self._frame(src, dst, 17, hdr + payload))


# ----------------------------------------------------------------------------- DNS
def dns_query(txid: int, name: str, qtype: int = 1) -> bytes:
    q = b"".join(bytes([len(p)]) + p.encode() for p in name.split(".")) + b"\0"
    return struct.pack("!HHHHHH", txid, 0x0100, 1, 0, 0, 0) + q + struct.pack("!HH", qtype, 1)


def parse_dns_question(payload: bytes) -> tuple[str, int, bool] | None:
    """Return (qname, qtype, is_response) for a DNS message, or None."""
    if len(payload) < 17:
        return None
    flags, qdcount = struct.unpack("!HH", payload[2:6])
    if qdcount < 1:
        return None
    labels, i = [], 12
    while i < len(payload):
        n = payload[i]
        if n == 0:
            i += 1
            break
        if n & 0xC0 or i + 1 + n > len(payload):
            return None
        labels.append(payload[i + 1:i + 1 + n].decode("ascii", errors="replace"))
        i += 1 + n
    if i + 4 > len(payload) or not labels:
        return None
    qtype = struct.unpack("!H", payload[i:i + 2])[0]
    return ".".join(labels).lower(), qtype, bool(flags & 0x8000)


DNS_TYPES = {1: "A", 2: "NS", 5: "CNAME", 15: "MX", 16: "TXT", 28: "AAAA", 33: "SRV", 65: "HTTPS"}
