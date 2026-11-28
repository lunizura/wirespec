from __future__ import annotations

import socket
import struct
import zlib
from pathlib import Path
from typing import Literal, Sequence

from wirespec.ksy_parser import dump_ksy
from wirespec.models import (
    Endian,
    FieldSpec,
    MessageSpec,
    ScalarKind,
    WireSpec,
)


def game_net_spec() -> WireSpec:
    return WireSpec(
        id="game_net",
        title="GameNet Binary Protocol",
        transport="tcp",
        default_port=27015,
        endian=Endian.LE,
        framing="length_prefix",
        header_fields=[
            FieldSpec(
                id="magic", kind=ScalarKind.BYTES, size=2, contents=[0x57, 0x50], role="magic"
            ),
            FieldSpec(id="payload_len", kind=ScalarKind.U16, role="length", length_bias=11),
            FieldSpec(id="opcode", kind=ScalarKind.U8, enum_name="opcode", role="opcode"),
            FieldSpec(id="seq", kind=ScalarKind.U16, role="seq"),
        ],
        trailer_fields=[
            FieldSpec(id="checksum_crc32", kind=ScalarKind.U32, role="crc32"),
        ],
        enums={
            "opcode": {
                0x01: "client_hello",
                0x02: "server_welcome",
                0x03: "pos_sync",
                0x04: "ping_ack",
            }
        },
        messages=[
            MessageSpec(
                opcode=0x01,
                name="client_hello",
                direction="c2s",
                fields=[
                    FieldSpec(id="protocol_ver", kind=ScalarKind.U32),
                    FieldSpec(id="name_len", kind=ScalarKind.U8),
                    FieldSpec(id="player_name", kind=ScalarKind.STR, size="name_len"),
                ],
            ),
            MessageSpec(
                opcode=0x02,
                name="server_welcome",
                direction="s2c",
                fields=[
                    FieldSpec(id="session_id", kind=ScalarKind.U32),
                    FieldSpec(id="tick_rate", kind=ScalarKind.F32),
                ],
            ),
            MessageSpec(
                opcode=0x03,
                name="pos_sync",
                direction="c2s",
                fields=[
                    FieldSpec(id="x", kind=ScalarKind.F32),
                    FieldSpec(id="y", kind=ScalarKind.F32),
                    FieldSpec(id="z", kind=ScalarKind.F32),
                ],
            ),
            MessageSpec(
                opcode=0x04,
                name="ping_ack",
                direction="both",
                fields=[
                    FieldSpec(id="nonce", kind=ScalarKind.U32),
                ],
            ),
        ],
    )


def iot_sensor_spec() -> WireSpec:
    return WireSpec(
        id="iot_sensor",
        title="IoT Sensor Telemetry Protocol",
        transport="udp",
        default_port=5683,
        endian=Endian.BE,
        framing="datagram",
        header_fields=[
            FieldSpec(
                id="magic", kind=ScalarKind.BYTES, size=2, contents=[0xAA, 0x55], role="magic"
            ),
            FieldSpec(id="opcode", kind=ScalarKind.U8, enum_name="opcode", role="opcode"),
            FieldSpec(id="seq", kind=ScalarKind.U16, role="seq"),
        ],
        trailer_fields=[],
        enums={
            "opcode": {
                0x10: "sensor_reg",
                0x11: "reg_ack",
                0x12: "telemetry",
            }
        },
        messages=[
            MessageSpec(
                opcode=0x10,
                name="sensor_reg",
                direction="c2s",
                fields=[
                    FieldSpec(id="device_id", kind=ScalarKind.U32),
                    FieldSpec(id="fw_ver", kind=ScalarKind.U16),
                ],
            ),
            MessageSpec(
                opcode=0x11,
                name="reg_ack",
                direction="s2c",
                fields=[
                    FieldSpec(id="status", kind=ScalarKind.U8),
                    FieldSpec(id="interval_ms", kind=ScalarKind.U32),
                ],
            ),
            MessageSpec(
                opcode=0x12,
                name="telemetry",
                direction="c2s",
                fields=[
                    FieldSpec(id="temp_c", kind=ScalarKind.F32),
                    FieldSpec(id="humidity", kind=ScalarKind.U16),
                ],
            ),
        ],
    )


def _encode_game_net_frame(opcode: int, seq: int, body: bytes) -> bytes:
    header = struct.pack("<2sHBH", b"WP", len(body), opcode, seq)
    no_crc = header + body
    crc = zlib.crc32(no_crc) & 0xFFFFFFFF
    return no_crc + struct.pack("<I", crc)


def _encode_iot_frame(opcode: int, seq: int, body: bytes) -> bytes:
    return struct.pack(">2sBH", b"\xaa\x55", opcode, seq) + body


def build_ethernet_ipv4_tcp(
    src_ip: str,
    src_port: int,
    dst_ip: str,
    dst_port: int,
    tcp_seq: int,
    tcp_flags: int,
    payload: bytes,
    *,
    pad_to_60: bool = True,
    vlan_tag: int | None = None,
) -> bytes:
    tcp_hdr = struct.pack(
        ">HHIIHHHH",
        src_port,
        dst_port,
        tcp_seq & 0xFFFFFFFF,
        0,
        (5 << 12) | (tcp_flags & 0x3F),
        65535,
        0,
        0,
    )
    l4 = tcp_hdr + payload
    ip_total = 20 + len(l4)
    ip_hdr = struct.pack(
        ">BBHHHBBH4s4s",
        0x45,
        0,
        ip_total,
        1,
        0,
        64,
        6,
        0,
        socket.inet_aton(src_ip),
        socket.inet_aton(dst_ip),
    )
    dst_mac = b"\x00\x11\x22\x33\x44\x55"
    src_mac = b"\x66\x77\x88\x99\xaa\xbb"
    if vlan_tag is not None:
        eth = dst_mac + src_mac + struct.pack(">HH", 0x8100, vlan_tag) + struct.pack(">H", 0x0800)
    else:
        eth = dst_mac + src_mac + struct.pack(">H", 0x0800)
    frame = eth + ip_hdr + l4
    if pad_to_60 and len(frame) < 60:
        frame += b"\x00" * (60 - len(frame))
    return frame


def build_ethernet_ipv4_udp(
    src_ip: str,
    src_port: int,
    dst_ip: str,
    dst_port: int,
    payload: bytes,
    *,
    pad_to_60: bool = True,
) -> bytes:
    udp_len = 8 + len(payload)
    udp_hdr = struct.pack(">HHHH", src_port, dst_port, udp_len, 0)
    l4 = udp_hdr + payload
    ip_total = 20 + len(l4)
    ip_hdr = struct.pack(
        ">BBHHHBBH4s4s",
        0x45,
        0,
        ip_total,
        1,
        0,
        64,
        17,
        0,
        socket.inet_aton(src_ip),
        socket.inet_aton(dst_ip),
    )
    eth = b"\x00\x11\x22\x33\x44\x55\x66\x77\x88\x99\xaa\xbb\x08\x00"
    frame = eth + ip_hdr + l4
    if pad_to_60 and len(frame) < 60:
        frame += b"\x00" * (60 - len(frame))
    return frame


def write_classic_pcap(
    packets: Sequence[tuple[int, bytes]],
    *,
    endian: Literal["<", ">"] = "<",
    linktype: int = 1,
    nanosec: bool = False,
) -> bytes:
    magic = 0xA1B23C4D if nanosec else 0xA1B2C3D4
    out = bytearray(struct.pack(endian + "IHHiIII", magic, 2, 4, 0, 0, 65535, linktype))
    for ts_us, raw in packets:
        ts_sec = ts_us // 1_000_000
        ts_sub = (ts_us % 1_000_000) * (1000 if nanosec else 1)
        out.extend(struct.pack(endian + "IIII", ts_sec, ts_sub, len(raw), len(raw)))
        out.extend(raw)
    return bytes(out)


def write_pcapng(
    packets: Sequence[tuple[int, bytes]],
    *,
    endian: Literal["<", ">"] = "<",
    linktype: int = 1,
) -> bytes:
    out = bytearray()

    def add_block(block_type: int, body: bytes) -> None:
        pad_len = (-len(body)) & 3
        total_len = 12 + len(body) + pad_len
        out.extend(struct.pack(endian + "II", block_type, total_len))
        out.extend(body)
        out.extend(b"\x00" * pad_len)
        out.extend(struct.pack(endian + "I", total_len))

    # SHB: byte_order_magic = 0x1A2B3C4D in native endian
    shb_body = struct.pack(endian + "IHHq", 0x1A2B3C4D, 1, 0, -1)
    add_block(0x0A0D0D0A, shb_body)

    # IDB: linktype, reserved, snaplen
    idb_body = struct.pack(endian + "HHI", linktype, 0, 65535)
    add_block(0x00000001, idb_body)

    # EPB blocks
    for ts_us, raw in packets:
        ts_hi = (ts_us >> 32) & 0xFFFFFFFF
        ts_lo = ts_us & 0xFFFFFFFF
        epb_hdr = struct.pack(endian + "IIIII", 0, ts_hi, ts_lo, len(raw), len(raw))
        add_block(0x00000006, epb_hdr + raw)

    return bytes(out)


def make_game_net_pcapng() -> bytes:
    c_ip, c_port = "192.168.1.50", 51420
    s_ip, s_port = "10.0.0.10", 27015

    # 8 protocol frames covering all 4 opcodes
    name = b"lunizura"
    f1 = _encode_game_net_frame(0x01, 1, struct.pack("<IB", 42, len(name)) + name)
    f2 = _encode_game_net_frame(0x02, 1, struct.pack("<If", 0xCAFEBABE, 60.0))
    f3 = _encode_game_net_frame(0x03, 2, struct.pack("<fff", 12.5, 4.0, -3.25))
    f4 = _encode_game_net_frame(0x04, 2, struct.pack("<I", 0x11223344))
    f5 = _encode_game_net_frame(0x03, 3, struct.pack("<fff", 14.0, 4.0, -2.5))
    f6 = _encode_game_net_frame(0x04, 3, struct.pack("<I", 0x55667788))
    f7 = _encode_game_net_frame(0x03, 4, struct.pack("<fff", 15.5, 4.5, -1.75))
    f8 = _encode_game_net_frame(0x04, 4, struct.pack("<I", 0x99AABBCC))

    pkts: list[tuple[int, bytes]] = []
    t = 1_000_000
    c_seq = 1000
    s_seq = 5000

    # TCP SYN / SYN-ACK / ACK handshake (60B Ethernet minimum-frame zero-padded!)
    pkts.append((t, build_ethernet_ipv4_tcp(c_ip, c_port, s_ip, s_port, c_seq, 0x02, b"")))
    c_seq += 1
    t += 500
    pkts.append((t, build_ethernet_ipv4_tcp(s_ip, s_port, c_ip, c_port, s_seq, 0x12, b"")))
    s_seq += 1
    t += 500
    pkts.append((t, build_ethernet_ipv4_tcp(c_ip, c_port, s_ip, s_port, c_seq, 0x10, b"")))

    # f1: client_hello (c2s)
    t += 1000
    pkts.append((t, build_ethernet_ipv4_tcp(c_ip, c_port, s_ip, s_port, c_seq, 0x18, f1)))
    c_seq += len(f1)

    # f2: server_welcome (s2c) - intentionally split into 2 TCP segments (both padded to 60B!)
    t += 1000
    split_a, split_b = f2[:5], f2[5:]
    pkts.append((t, build_ethernet_ipv4_tcp(s_ip, s_port, c_ip, c_port, s_seq, 0x10, split_a)))
    t += 400
    pkts.append(
        (
            t,
            build_ethernet_ipv4_tcp(
                s_ip, s_port, c_ip, c_port, s_seq + len(split_a), 0x18, split_b
            ),
        )
    )
    # Intentional retransmit of split_a after split_b!
    t += 200
    pkts.append((t, build_ethernet_ipv4_tcp(s_ip, s_port, c_ip, c_port, s_seq, 0x10, split_a)))
    s_seq += len(f2)

    # f3: pos_sync (c2s) + intentional partial retransmit
    t += 1000
    pkts.append((t, build_ethernet_ipv4_tcp(c_ip, c_port, s_ip, s_port, c_seq, 0x18, f3)))
    t += 150
    pkts.append((t, build_ethernet_ipv4_tcp(c_ip, c_port, s_ip, s_port, c_seq, 0x18, f3[:8])))
    c_seq += len(f3)

    # f4: ping_ack (s2c) - short 15B payload -> padded to 60B Ethernet min frame
    t += 1000
    pkts.append((t, build_ethernet_ipv4_tcp(s_ip, s_port, c_ip, c_port, s_seq, 0x18, f4)))
    s_seq += len(f4)

    # f5: pos_sync (c2s)
    t += 1000
    pkts.append((t, build_ethernet_ipv4_tcp(c_ip, c_port, s_ip, s_port, c_seq, 0x18, f5)))
    c_seq += len(f5)

    # f6: ping_ack (s2c)
    t += 1000
    pkts.append((t, build_ethernet_ipv4_tcp(s_ip, s_port, c_ip, c_port, s_seq, 0x18, f6)))
    s_seq += len(f6)

    # f7: pos_sync (c2s)
    t += 1000
    pkts.append((t, build_ethernet_ipv4_tcp(c_ip, c_port, s_ip, s_port, c_seq, 0x18, f7)))
    c_seq += len(f7)

    # f8: ping_ack (s2c)
    t += 1000
    pkts.append((t, build_ethernet_ipv4_tcp(s_ip, s_port, c_ip, c_port, s_seq, 0x18, f8)))
    s_seq += len(f8)

    return write_pcapng(pkts, endian="<", linktype=1)


def make_iot_sensor_pcap() -> bytes:
    c_ip, c_port = "192.168.10.22", 49152
    s_ip, s_port = "192.168.10.1", 5683

    d1 = _encode_iot_frame(0x10, 1, struct.pack(">IH", 0x10203040, 204))
    d2 = _encode_iot_frame(0x11, 1, struct.pack(">BI", 0, 5000))
    d3 = _encode_iot_frame(0x12, 2, struct.pack(">fH", 24.5, 580))
    d4 = _encode_iot_frame(0x12, 3, struct.pack(">fH", 25.25, 595))
    d5 = _encode_iot_frame(0x10, 4, struct.pack(">IH", 0x10203041, 205))
    d6 = _encode_iot_frame(0x11, 4, struct.pack(">BI", 1, 10000))
    d7 = _encode_iot_frame(0x12, 5, struct.pack(">fH", 26.0, 610))

    pkts = [
        (1_000_000, build_ethernet_ipv4_udp(c_ip, c_port, s_ip, s_port, d1)),
        (1_005_000, build_ethernet_ipv4_udp(s_ip, s_port, c_ip, c_port, d2)),
        (1_010_000, build_ethernet_ipv4_udp(c_ip, c_port, s_ip, s_port, d3)),
        (1_015_000, build_ethernet_ipv4_udp(c_ip, c_port, s_ip, s_port, d4)),
        (1_020_000, build_ethernet_ipv4_udp(c_ip, c_port, s_ip, s_port, d5)),
        (1_025_000, build_ethernet_ipv4_udp(s_ip, s_port, c_ip, c_port, d6)),
        (1_030_000, build_ethernet_ipv4_udp(c_ip, c_port, s_ip, s_port, d7)),
    ]
    return write_classic_pcap(pkts, endian="<", linktype=1)


def make_demo_captures(output_dir: Path | str | None = None) -> dict[str, bytes]:
    captures: dict[str, bytes] = {
        "game_net.pcapng": make_game_net_pcapng(),
        "iot_sensor.pcap": make_iot_sensor_pcap(),
        "game_net.ksy": dump_ksy(game_net_spec()).encode("utf-8"),
    }
    if output_dir is not None:
        out_path = Path(output_dir)
        out_path.mkdir(parents=True, exist_ok=True)
        for fname, content in captures.items():
            (out_path / fname).write_bytes(content)
    return captures
