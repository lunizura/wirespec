from __future__ import annotations

import socket
import struct
from dataclasses import dataclass
from pathlib import Path
from typing import Literal, Sequence

from wirespec.errors import PcapFormatError

_PCAP_LE_US = b"\xd4\xc3\xb2\xa1"
_PCAP_LE_NS = b"\x4d\x3c\xb2\xa1"
_PCAP_BE_US = b"\xa1\xb2\xc3\xd4"
_PCAP_BE_NS = b"\xa1\xb2\x3c\x4d"
_PCAPNG_SHB = b"\x0a\x0d\x0d\x0a"


@dataclass(frozen=True)
class PacketRecord:
    ts_us: int
    proto: Literal["tcp", "udp"]
    src_ip: str
    src_port: int
    dst_ip: str
    dst_port: int
    tcp_seq: int
    tcp_flags: int
    payload: bytes


@dataclass(frozen=True)
class FlowTurn:
    direction: Literal["c2s", "s2c"]
    ts_us: int
    data: bytes


@dataclass
class FlowSession:
    transport: Literal["tcp", "udp"]
    client_endpoint: tuple[str, int]
    server_endpoint: tuple[str, int]
    c2s_stream: bytes
    s2c_stream: bytes
    turns: list[FlowTurn]


def _decode_link_packet(pkt: bytes, linktype: int, ts_us: int) -> PacketRecord | None:
    if not pkt:
        return None

    if linktype == 1:
        if len(pkt) < 14:
            return None
        ethertype = struct.unpack_from(">H", pkt, 12)[0]
        ip_off = 14
        while ethertype in (0x8100, 0x88A8):
            if len(pkt) < ip_off + 4:
                return None
            ethertype = struct.unpack_from(">H", pkt, ip_off + 2)[0]
            ip_off += 4
        if ethertype not in (0x0800, 0x86DD):
            return None
    elif linktype == 101:
        ip_off = 0
    elif linktype == 0:
        if len(pkt) < 4:
            return None
        ip_off = 4
    else:
        raise PcapFormatError(f"Unsupported linktype: {linktype}")

    if len(pkt) <= ip_off:
        return None

    version = pkt[ip_off] >> 4
    if version == 4:
        if len(pkt) < ip_off + 20:
            return None
        ihl = (pkt[ip_off] & 0x0F) * 4
        if ihl < 20 or len(pkt) < ip_off + ihl:
            return None
        ip_total_len = struct.unpack_from(">H", pkt, ip_off + 2)[0]
        if ip_total_len < ihl:
            return None
        # CRITICAL IPv4 TRAILER CLAMP: strips Ethernet 60-byte minimum-frame zero padding
        end_off = min(len(pkt), ip_off + ip_total_len)
        ip_pkt = pkt[ip_off:end_off]
        if len(ip_pkt) < ihl:
            return None
        proto_num = ip_pkt[9]
        src_ip = socket.inet_ntoa(ip_pkt[12:16])
        dst_ip = socket.inet_ntoa(ip_pkt[16:20])
        l4 = ip_pkt[ihl:]
    elif version == 6:
        if len(pkt) < ip_off + 40:
            return None
        payload_len = struct.unpack_from(">H", pkt, ip_off + 4)[0]
        proto_num = pkt[ip_off + 6]
        src_ip = socket.inet_ntop(socket.AF_INET6, pkt[ip_off + 8 : ip_off + 24])
        dst_ip = socket.inet_ntop(socket.AF_INET6, pkt[ip_off + 24 : ip_off + 40])
        end_off = min(len(pkt), ip_off + 40 + payload_len)
        l4 = pkt[ip_off + 40 : end_off]
    else:
        return None

    if proto_num == 6:
        if len(l4) < 20:
            return None
        src_port, dst_port, tcp_seq, _ack, flags_word = struct.unpack_from(">HHIIH", l4, 0)
        hdr_len = ((flags_word >> 12) & 0xF) * 4
        if hdr_len < 20 or hdr_len > len(l4):
            return None
        tcp_flags = flags_word & 0x3F
        payload = l4[hdr_len:]
        return PacketRecord(
            ts_us=ts_us,
            proto="tcp",
            src_ip=src_ip,
            src_port=src_port,
            dst_ip=dst_ip,
            dst_port=dst_port,
            tcp_seq=tcp_seq,
            tcp_flags=tcp_flags,
            payload=payload,
        )
    if proto_num == 17:
        if len(l4) < 8:
            return None
        src_port, dst_port, udp_len, _csum = struct.unpack_from(">HHHH", l4, 0)
        if udp_len < 8:
            return None
        payload = l4[8 : min(len(l4), udp_len)]
        return PacketRecord(
            ts_us=ts_us,
            proto="udp",
            src_ip=src_ip,
            src_port=src_port,
            dst_ip=dst_ip,
            dst_port=dst_port,
            tcp_seq=0,
            tcp_flags=0,
            payload=payload,
        )
    return None


def _parse_classic_pcap(data: bytes) -> list[PacketRecord]:
    if len(data) < 24:
        raise PcapFormatError("Classic .pcap file shorter than 24-byte global header")

    magic = data[:4]
    if magic == _PCAP_LE_US:
        endian, ts_div = "<", 1
    elif magic == _PCAP_LE_NS:
        endian, ts_div = "<", 1000
    elif magic == _PCAP_BE_US:
        endian, ts_div = ">", 1
    elif magic == _PCAP_BE_NS:
        endian, ts_div = ">", 1000
    else:
        raise PcapFormatError(f"Unrecognized .pcap magic bytes: {magic!r}")

    _magic, _maj, _min, _tz, _sigfigs, _snaplen, linktype = struct.unpack_from(
        endian + "IHHiIII", data, 0
    )

    records: list[PacketRecord] = []
    pos = 24
    while pos < len(data):
        if pos + 16 > len(data):
            raise PcapFormatError(f"Truncated .pcap packet header at offset {pos}")
        ts_sec, ts_sub, incl_len, _orig_len = struct.unpack_from(endian + "IIII", data, pos)
        pos += 16
        if pos + incl_len > len(data):
            raise PcapFormatError(f"Truncated .pcap packet payload at offset {pos}")
        pkt = data[pos : pos + incl_len]
        pos += incl_len
        ts_us = ts_sec * 1_000_000 + (ts_sub // ts_div)
        rec = _decode_link_packet(pkt, linktype, ts_us)
        if rec is not None:
            records.append(rec)
    return records


def _parse_pcapng(data: bytes) -> list[PacketRecord]:
    if len(data) < 28 or data[:4] != _PCAPNG_SHB:
        raise PcapFormatError("Invalid .pcapng header (expected Section Header Block)")

    pos = 0
    endian = "<"
    iface_linktypes: list[int] = []
    records: list[PacketRecord] = []

    while pos < len(data):
        if pos + 12 > len(data):
            raise PcapFormatError(f"Truncated .pcapng block header at offset {pos}")

        raw_type = data[pos : pos + 4]
        if raw_type == _PCAPNG_SHB:
            bom = struct.unpack_from("<I", data, pos + 8)[0]
            if bom == 0x1A2B3C4D:
                endian = "<"
            elif bom == 0x4D3C2B1A:
                endian = ">"
            else:
                raise PcapFormatError(f"Invalid .pcapng byte-order magic: 0x{bom:08x}")
            iface_linktypes = []

        block_type, total_len = struct.unpack_from(endian + "II", data, pos)
        if total_len < 12 or pos + total_len > len(data):
            raise PcapFormatError(f"Invalid .pcapng block total_len={total_len} at offset {pos}")
        if block_type == 0x0A0D0D0A and total_len < 28:
            raise PcapFormatError(
                f"Truncated .pcapng SHB block total_len={total_len} at offset {pos}"
            )
        trailer_len = struct.unpack_from(endian + "I", data, pos + total_len - 4)[0]
        if trailer_len != total_len:
            raise PcapFormatError(
                f"Mismatched .pcapng block trailer_len={trailer_len} != {total_len} at offset {pos}"
            )

        if block_type == 0x00000001:  # IDB
            if total_len < 20:
                raise PcapFormatError(f"Truncated IDB block at offset {pos}")
            linktype = struct.unpack_from(endian + "H", data, pos + 8)[0]
            iface_linktypes.append(linktype)
        elif block_type == 0x00000006:  # EPB
            if total_len < 32:
                raise PcapFormatError(f"Truncated EPB block at offset {pos}")
            iface_id, ts_hi, ts_lo, cap_len, _orig_len = struct.unpack_from(
                endian + "IIIII", data, pos + 8
            )
            if iface_id >= len(iface_linktypes):
                raise PcapFormatError(f"EPB references unknown interface_id={iface_id}")
            if 28 + cap_len > total_len - 4:
                raise PcapFormatError(f"EPB cap_len={cap_len} exceeds block bounds at {pos}")
            pkt = data[pos + 28 : pos + 28 + cap_len]
            ts_us = (ts_hi << 32) | ts_lo
            rec = _decode_link_packet(pkt, iface_linktypes[iface_id], ts_us)
            if rec is not None:
                records.append(rec)

        pos += (total_len + 3) & ~3

    return records


def read_pcap_bytes(data: bytes) -> list[PacketRecord]:
    if len(data) < 4:
        raise PcapFormatError("Capture data is too short")
    magic = data[:4]
    if magic == _PCAPNG_SHB:
        return _parse_pcapng(data)
    if magic in (_PCAP_LE_US, _PCAP_LE_NS, _PCAP_BE_US, _PCAP_BE_NS):
        return _parse_classic_pcap(data)
    raise PcapFormatError(f"Unsupported capture format magic: {magic!r}")


def read_pcap_packets(path: Path | str) -> list[PacketRecord]:
    data = Path(path).read_bytes()
    return read_pcap_bytes(data)


def _unwrap_seq(seq: int, ref_seq: int) -> int:
    delta = (seq - ref_seq + 0x80000000) & 0xFFFFFFFF
    return ref_seq + delta - 0x80000000


def _reassemble_tcp_direction(
    pkts: list[PacketRecord],
    direction: Literal["c2s", "s2c"],
) -> tuple[bytes, list[FlowTurn]]:
    non_empty = [p for p in pkts if p.payload]
    if not non_empty:
        return b"", []

    ref_seq = non_empty[0].tcp_seq
    ordered = sorted(
        non_empty,
        key=lambda p: (_unwrap_seq(p.tcp_seq, ref_seq), p.ts_us),
    )

    out = bytearray()
    turns: list[FlowTurn] = []
    next_seq: int | None = None
    last_ts: int | None = None

    for p in ordered:
        seq = _unwrap_seq(p.tcp_seq, ref_seq)
        payload = p.payload
        if next_seq is None:
            next_seq = seq
        elif seq < next_seq:
            overlap = next_seq - seq
            if overlap >= len(payload):
                continue
            payload = payload[overlap:]
        out.extend(payload)
        eff_ts = p.ts_us if last_ts is None else max(last_ts, p.ts_us)
        last_ts = eff_ts
        turns.append(FlowTurn(direction=direction, ts_us=eff_ts, data=payload))
        next_seq = seq + len(p.payload)

    return bytes(out), turns


def _merge_ordered_turns(c2s_turns: list[FlowTurn], s2c_turns: list[FlowTurn]) -> list[FlowTurn]:
    merged: list[FlowTurn] = []
    i = 0
    j = 0
    while i < len(c2s_turns) and j < len(s2c_turns):
        if c2s_turns[i].ts_us <= s2c_turns[j].ts_us:
            merged.append(c2s_turns[i])
            i += 1
        else:
            merged.append(s2c_turns[j])
            j += 1
    if i < len(c2s_turns):
        merged.extend(c2s_turns[i:])
    if j < len(s2c_turns):
        merged.extend(s2c_turns[j:])
    return merged


def reassemble_flows(
    packets: Sequence[PacketRecord],
    *,
    port_hint: int | None = None,
) -> list[FlowSession]:
    grouped: dict[
        tuple[Literal["tcp", "udp"], tuple[str, int], tuple[str, int]], list[PacketRecord]
    ] = {}
    for pkt in packets:
        ep_a = (pkt.src_ip, pkt.src_port)
        ep_b = (pkt.dst_ip, pkt.dst_port)
        lo, hi = (ep_a, ep_b) if ep_a <= ep_b else (ep_b, ep_a)
        key = (pkt.proto, lo, hi)
        grouped.setdefault(key, []).append(pkt)

    sessions: list[FlowSession] = []
    for (proto, ep_a, ep_b), flow_pkts in grouped.items():
        flow_pkts_sorted = sorted(flow_pkts, key=lambda p: p.ts_us)
        client_ep: tuple[str, int] | None = None

        if port_hint is not None:
            if ep_a[1] == port_hint and ep_b[1] != port_hint:
                client_ep = ep_b
            elif ep_b[1] == port_hint and ep_a[1] != port_hint:
                client_ep = ep_a

        if client_ep is None and proto == "tcp":
            for p in flow_pkts_sorted:
                if (p.tcp_flags & 0x02) != 0 and (p.tcp_flags & 0x10) == 0:
                    client_ep = (p.src_ip, p.src_port)
                    break

        if client_ep is None:
            first = flow_pkts_sorted[0]
            client_ep = (first.src_ip, first.src_port)

        server_ep = ep_b if client_ep == ep_a else ep_a

        c2s_pkts = [p for p in flow_pkts_sorted if (p.src_ip, p.src_port) == client_ep]
        s2c_pkts = [p for p in flow_pkts_sorted if (p.src_ip, p.src_port) == server_ep]

        if proto == "tcp":
            c2s_stream, c2s_turns = _reassemble_tcp_direction(c2s_pkts, "c2s")
            s2c_stream, s2c_turns = _reassemble_tcp_direction(s2c_pkts, "s2c")
            turns = _merge_ordered_turns(c2s_turns, s2c_turns)
        else:
            c2s_turns = [
                FlowTurn(direction="c2s", ts_us=p.ts_us, data=p.payload)
                for p in c2s_pkts
                if p.payload
            ]
            s2c_turns = [
                FlowTurn(direction="s2c", ts_us=p.ts_us, data=p.payload)
                for p in s2c_pkts
                if p.payload
            ]
            c2s_stream = b"".join(t.data for t in c2s_turns)
            s2c_stream = b"".join(t.data for t in s2c_turns)
            turns = sorted(c2s_turns + s2c_turns, key=lambda t: t.ts_us)

        if c2s_stream or s2c_stream:
            sessions.append(
                FlowSession(
                    transport=proto,
                    client_endpoint=client_ep,
                    server_endpoint=server_ep,
                    c2s_stream=c2s_stream,
                    s2c_stream=s2c_stream,
                    turns=turns,
                )
            )

    return sessions


def read_flows(path: Path | str, *, port_hint: int | None = None) -> list[FlowSession]:
    return reassemble_flows(read_pcap_packets(path), port_hint=port_hint)
