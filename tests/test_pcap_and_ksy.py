from __future__ import annotations

import socket
import struct
import zlib

import pytest

from wirespec.errors import KsySchemaError, PcapFormatError
from wirespec.infer import infer_wirespec
from wirespec.ksy_parser import dump_ksy, load_ksy, parse_yaml_subset
from wirespec.models import (
    Endian,
    FieldSpec,
    MessageSpec,
    ScalarKind,
    WireSpec,
    effective_fixed_size,
    validate_spec,
)
from wirespec.pcap_reader import read_pcap_bytes, reassemble_flows
from wirespec.synthetic_pcaps import (
    build_ethernet_ipv4_tcp,
    build_ethernet_ipv4_udp,
    game_net_spec,
    iot_sensor_spec,
    make_demo_captures,
    write_classic_pcap,
    write_pcapng,
)


def test_pcap_le_and_be_and_nanosec() -> None:
    payload = b"\xaa\x55\x10\x00\x01\x01\x02\x03\x04"
    eth = build_ethernet_ipv4_udp("10.0.0.2", 40000, "10.0.0.1", 5683, payload, pad_to_60=True)
    assert len(eth) == 60  # Verify Ethernet minimum frame zero-padding is present

    for endian in ("<", ">"):
        for nanosec in (False, True):
            raw = write_classic_pcap([(1_234_567, eth)], endian=endian, nanosec=nanosec)  # type: ignore[arg-type]
            pkts = read_pcap_bytes(raw)
            assert len(pkts) == 1
            assert pkts[0].ts_us == 1_234_567
            assert pkts[0].proto == "udp"
            assert pkts[0].payload == payload  # Zero padding MUST be stripped


def test_pcap_vlan_raw_ip_and_loopback() -> None:
    payload = b"HELLO_VLAN"
    vlan_eth = build_ethernet_ipv4_tcp(
        "10.1.1.2", 50000, "10.1.1.1", 9000, 100, 0x18, payload, vlan_tag=100
    )
    raw_pcap = write_classic_pcap([(500, vlan_eth)], linktype=1)
    pkts = read_pcap_bytes(raw_pcap)
    assert len(pkts) == 1
    assert pkts[0].payload == payload

    # Raw IP (linktype=101)
    ip_only = vlan_eth[18:]  # strip 14B MAC+802.1Q + 4B ethertype
    raw_ip_pcap = write_classic_pcap([(600, ip_only)], linktype=101)
    pkts_raw = read_pcap_bytes(raw_ip_pcap)
    assert len(pkts_raw) == 1
    assert pkts_raw[0].payload == payload

    # BSD Loopback (linktype=0)
    lo_pkt = struct.pack("<I", 2) + ip_only
    lo_pcap = write_classic_pcap([(700, lo_pkt)], linktype=0)
    pkts_lo = read_pcap_bytes(lo_pcap)
    assert len(pkts_lo) == 1
    assert pkts_lo[0].payload == payload


def test_pcapng_be_and_ipv6() -> None:
    udp_payload = b"\x01\x02\x03\x04\x05"
    udp_hdr = struct.pack(">HHHH", 50001, 5683, 8 + len(udp_payload), 0)
    l4 = udp_hdr + udp_payload
    ipv6_hdr = struct.pack(
        ">IHBB16s16s",
        6 << 28,
        len(l4),
        17,
        64,
        socket.inet_pton(socket.AF_INET6, "::1"),
        socket.inet_pton(socket.AF_INET6, "::1"),
    )
    eth = b"\x00" * 12 + struct.pack(">H", 0x86DD) + ipv6_hdr + l4
    raw_ng = write_pcapng([(2_000_000, eth)], endian=">", linktype=1)
    pkts = read_pcap_bytes(raw_ng)
    assert len(pkts) == 1
    assert pkts[0].src_ip == "::1"
    assert pkts[0].payload == udp_payload


def test_game_net_pcapng_reassembly_and_dedup() -> None:
    captures = make_demo_captures()
    pkts = read_pcap_bytes(captures["game_net.pcapng"])
    flows = reassemble_flows(pkts)
    assert len(flows) == 1
    flow = flows[0]
    assert flow.transport == "tcp"
    assert flow.server_endpoint == ("10.0.0.10", 27015)

    # Verify every frame in c2s_stream and s2c_stream parses cleanly with valid magic + CRC32
    for stream in (flow.c2s_stream, flow.s2c_stream):
        pos = 0
        count = 0
        while pos < len(stream):
            assert stream[pos : pos + 2] == b"WP"
            body_len = struct.unpack_from("<H", stream, pos + 2)[0]
            frame_len = body_len + 11
            frame = stream[pos : pos + frame_len]
            assert len(frame) == frame_len
            expected_crc = struct.unpack_from("<I", frame, frame_len - 4)[0]
            assert (zlib.crc32(frame[:-4]) & 0xFFFFFFFF) == expected_crc
            pos += frame_len
            count += 1
        assert pos == len(stream)
        assert count == 4


def test_tcp_out_of_order_and_overlap_trim() -> None:
    p1 = build_ethernet_ipv4_tcp("1.1.1.1", 1234, "2.2.2.2", 9000, 100, 0x18, b"ABCDEF")
    p2_ooo = build_ethernet_ipv4_tcp("1.1.1.1", 1234, "2.2.2.2", 9000, 106, 0x18, b"GHIJ")
    p3_overlap = build_ethernet_ipv4_tcp("1.1.1.1", 1234, "2.2.2.2", 9000, 104, 0x18, b"EFGHIJKL")
    raw = write_classic_pcap([(100, p1), (200, p2_ooo), (300, p3_overlap)])
    # Put p2_ooo earlier timestamp than p3_overlap, also test OOO sequence arrival
    raw_ooo = write_classic_pcap([(100, p2_ooo), (200, p1), (300, p3_overlap)])
    for blob in (raw, raw_ooo):
        flows = reassemble_flows(read_pcap_bytes(blob))
        assert len(flows) == 1
        assert flows[0].c2s_stream == b"ABCDEFGHIJKL"


def test_pcap_malformed_errors() -> None:
    with pytest.raises(PcapFormatError):
        read_pcap_bytes(b"BAD!")
    with pytest.raises(PcapFormatError):
        read_pcap_bytes(b"\xd4\xc3\xb2\xa1" + b"\x00" * 10)


def test_ksy_roundtrip_and_yaml_subset() -> None:
    for spec in (game_net_spec(), iot_sensor_spec()):
        ksy_text = dump_ksy(spec)
        reloaded = load_ksy(ksy_text)
        assert reloaded == spec
        # Also verify WireSpec JSON roundtrip
        assert WireSpec.from_json(spec.to_json()) == spec

    hand_ksy = """
# Hand-written Kaitai schema with comments and explicit endian
meta:
  id: custom_proto
  title: "Custom #1"
  endian: be
  ks-port: 9999
enums:
  op:
    0x01: hello
seq:
  - id: magic
    contents: [0xCA, 0xFE]
  - id: len
    type: u2le
    ks-length-bias: 5
  - id: op
    type: u1
    enum: op
  - id: body
    type:
      switch-on: op
      cases:
        0x01: hello
types:
  hello:
    seq:
      - id: label
        type: strz
        encoding: UTF-8
      - id: rest
        size-eos: true
"""
    parsed = load_ksy(hand_ksy)
    validate_spec(parsed)
    assert parsed.endian == Endian.BE
    assert parsed.default_port == 9999
    assert parsed.transport == "tcp"
    assert parsed.header_fields[1].endian == Endian.LE
    assert parsed.messages[0].fields[0].kind == ScalarKind.STRZ
    assert parsed.messages[0].fields[1].size == "eos"
    assert load_ksy(dump_ksy(parsed)) == parsed


def test_yaml_subset_rejects_tabs_and_reserved_ident() -> None:
    with pytest.raises(KsySchemaError):
        parse_yaml_subset("meta:\n\tid: foo\n")

    bad_ksy = """
meta:
  id: class
seq:
  - id: opcode
    type: u1
"""
    # meta.id goes through sanitize_ident, but field id "class" must fail validation
    bad_field_ksy = """
meta:
  id: ok_proto
seq:
  - id: class
    type: u1
"""
    with pytest.raises(KsySchemaError):
        load_ksy(bad_field_ksy)
    assert load_ksy(bad_ksy).id == "class_val"


def test_validate_spec_security_keywords_collisions_and_refs() -> None:
    base_hdr = [FieldSpec(id="op", kind=ScalarKind.U8, role="opcode")]

    # Finding 1: Enum names and entry names must be valid non-reserved identifiers; keys non-negative
    for bad_enums in (
        {"op = {}; os.execute('pwn'); local _x": {1: "ok"}},
        {"class": {1: "ok"}},
        {"op": {1: "bad;inject"}},
        {"op": {1: "local"}},
        {"op": {-1: "neg"}},
    ):
        s = WireSpec(
            id="e_proto",
            transport="udp",
            framing="datagram",
            header_fields=base_hdr,
            enums=bad_enums,
        )
        with pytest.raises(KsySchemaError):
            validate_spec(s)

    # Finding 2: effective_fixed_size & contents/size validation
    magic_no_size = FieldSpec(
        id="magic", kind=ScalarKind.BYTES, contents=[0xAA, 0x55], role="magic"
    )
    assert magic_no_size.fixed_byte_size() == 2
    assert effective_fixed_size(magic_no_size) == 2

    for bad_contents_field in (
        FieldSpec(id="m", kind=ScalarKind.BYTES, size=3, contents=[0xAA, 0x55]),
        FieldSpec(id="m", kind=ScalarKind.BYTES, size="eos", contents=[0xAA, 0x55]),
        FieldSpec(id="m", kind=ScalarKind.BYTES, contents=[]),
        FieldSpec(id="m", kind=ScalarKind.BYTES, contents=[0x100]),
        FieldSpec(id="m", kind=ScalarKind.U16, contents=[0xAA, 0x55, 0x01]),
    ):
        with pytest.raises(KsySchemaError):
            validate_spec(
                WireSpec(
                    id="c_proto",
                    transport="udp",
                    framing="datagram",
                    header_fields=[bad_contents_field],
                )
            )

    # Finding 5: Forward, missing, and non-integer size refs rejected
    for bad_fields in (
        [
            FieldSpec(id="txt", kind=ScalarKind.STR, size="later_len"),
            FieldSpec(id="later_len", kind=ScalarKind.U8),
        ],
        [FieldSpec(id="txt", kind=ScalarKind.STR, size="missing_len")],
        [
            FieldSpec(id="flt", kind=ScalarKind.F32),
            FieldSpec(id="blob", kind=ScalarKind.BYTES, size="flt"),
        ],
        [
            FieldSpec(id="raw", kind=ScalarKind.BYTES, size=4),
            FieldSpec(id="blob", kind=ScalarKind.BYTES, size="raw"),
        ],
    ):
        with pytest.raises(KsySchemaError):
            validate_spec(
                WireSpec(
                    id="ref_proto",
                    transport="udp",
                    framing="datagram",
                    header_fields=base_hdr,
                    messages=[MessageSpec(opcode=1, name="msg_a", fields=bad_fields)],
                )
            )

    # Finding 6: length role must be unsigned integer (U8/U16/U32/U64)
    for bad_len_kind in (
        ScalarKind.I8,
        ScalarKind.I16,
        ScalarKind.I32,
        ScalarKind.F32,
        ScalarKind.F64,
        ScalarKind.BYTES,
        ScalarKind.STR,
        ScalarKind.STRZ,
    ):
        with pytest.raises(KsySchemaError):
            validate_spec(
                WireSpec(
                    id="len_proto",
                    header_fields=[FieldSpec(id="plen", kind=bad_len_kind, role="length")],
                )
            )

    # Finding 7: variable-sized field before length rejected
    with pytest.raises(KsySchemaError):
        validate_spec(
            WireSpec(
                id="var_before_len",
                header_fields=[
                    FieldSpec(id="tag", kind=ScalarKind.STRZ),
                    FieldSpec(id="plen", kind=ScalarKind.U16, role="length"),
                ],
            )
        )

    # Finding 8: Python/C++20/Lua keywords (including "signed"), internal msg collisions, Pascal/UPPER collisions, negative opcode
    for kw in (
        "signed",
        "from",
        "def",
        "import",
        "pass",
        "new",
        "this",
        "throw",
        "override",
        "final",
        "local",
        "None",
        "True",
    ):
        with pytest.raises(KsySchemaError):
            validate_spec(
                WireSpec(
                    id="kw_proto",
                    transport="udp",
                    framing="datagram",
                    header_fields=[FieldSpec(id=kw, kind=ScalarKind.U8)],
                )
            )

    for bad_msg_name in ("header", "trailer", "frame_header", "frame", "opcode"):
        with pytest.raises(KsySchemaError):
            validate_spec(
                WireSpec(
                    id="col_proto",
                    transport="udp",
                    framing="datagram",
                    header_fields=base_hdr,
                    messages=[MessageSpec(opcode=1, name=bad_msg_name)],
                )
            )

    # PascalCase collision (foo_bar vs fooBar)
    with pytest.raises(KsySchemaError):
        validate_spec(
            WireSpec(
                id="pascal_col",
                transport="udp",
                framing="datagram",
                header_fields=base_hdr,
                messages=[
                    MessageSpec(opcode=1, name="foo_bar"),
                    MessageSpec(opcode=2, name="fooBar"),
                ],
            )
        )

    # UPPERCASE collision (foo vs Foo)
    with pytest.raises(KsySchemaError):
        validate_spec(
            WireSpec(
                id="upper_col",
                transport="udp",
                framing="datagram",
                header_fields=base_hdr,
                messages=[MessageSpec(opcode=1, name="foo"), MessageSpec(opcode=2, name="Foo")],
            )
        )

    # Negative opcode
    with pytest.raises(KsySchemaError):
        validate_spec(
            WireSpec(
                id="neg_op",
                transport="udp",
                framing="datagram",
                header_fields=base_hdr,
                messages=[MessageSpec(opcode=-1, name="bad_op")],
            )
        )


def test_ksy_parser_edge_cases_and_lossless_roundtrip() -> None:
    # Leading-zero decimal integers parse cleanly (never raw ValueError)
    parsed_lz = load_ksy(
        """
meta:
  id: leading_zero
  ks-port: 08080
  title:
seq:
  - id: magic
    contents: ["WP", 0x01]
  - id: op
    type: u1
    enum: op
  - id: body
    type:
      switch-on: op
      cases:
        op::hi: hi
enums:
  op:
    01: hi
types:
  hi:
    seq:
      - id: len
        type: u1
      - id: txt
        type: str
        encoding: UTF-8
        size: len
"""
    )
    assert parsed_lz.default_port == 8080
    assert parsed_lz.title == ""
    assert parsed_lz.header_fields[0].contents == [0x57, 0x50, 0x01]
    assert parsed_lz.header_fields[0].size == 3
    assert parsed_lz.messages[0].opcode == 1
    assert parsed_lz.messages[0].name == "hi"
    # Field named 'len' inside types: must NOT be auto-promoted to role="length"
    assert parsed_lz.messages[0].fields[0].role == "normal"

    # Malformed .ksy inputs must raise KsySchemaError, never raw ValueError/TypeError
    malformed_samples = [
        "meta:\n  id: bad_port\n  ks-port: abc\nseq:\n  - id: op\n    type: u1\n",
        "meta:\n  id: blank_port\n  ks-port:\nseq:\n  - id: op\n    type: u1\n",
        "meta:\n  id: bad_contents\nseq:\n  - id: m\n    contents: [true]\n",
        "meta:\n  id: bad_bias\nseq:\n  - id: len\n    type: u2\n    ks-length-bias: nope\n",
        (
            "meta:\n  id: bad_enum_case\nenums:\n  op:\n    1: hi\nseq:\n  - id: op\n    type: u1\n"
            "  - id: body\n    type:\n      switch-on: op\n      cases:\n        op::missing: hi\n"
            "types:\n  hi:\n    seq: []\n"
        ),
        ("meta:\n  id: bad_enum_val\nenums:\n  op:\n    1: true\nseq:\n  - id: op\n    type: u1\n"),
    ]
    for sample in malformed_samples:
        with pytest.raises(KsySchemaError):
            load_ksy(sample)

    # Negative mapping keys inside YAML list items must NOT be parsed as nested list items
    yaml_neg = parse_yaml_subset("items:\n  - a:\n    -1: foo\n")
    assert yaml_neg == {"items": [{"a": None, -1: "foo"}]}

    # Full round-trip fidelity: mixed-case ID, special title chars, boolean-like enum names,
    # normal-role 'len' in header & body, and trailers when messages is empty
    rt_spec = WireSpec(
        id="GameNetMixed",
        title='Line1\nLine2 \\ "quoted" \\"',
        transport="udp",
        default_port=9090,
        endian=Endian.BE,
        framing="datagram",
        header_fields=[
            FieldSpec(id="len", kind=ScalarKind.U8, role="normal"),
            FieldSpec(id="op", kind=ScalarKind.U8, enum_name="flag", role="opcode"),
        ],
        trailer_fields=[FieldSpec(id="checksum_crc32", kind=ScalarKind.U32, role="crc32")],
        enums={"flag": {0: "null", 1: "TRUE", 2: "FALSE"}},
        messages=[
            MessageSpec(
                opcode=1,
                name="echo",
                fields=[
                    FieldSpec(id="len", kind=ScalarKind.U8, role="normal"),
                    FieldSpec(id="seq", kind=ScalarKind.U16, role="normal"),
                ],
            )
        ],
    )
    assert load_ksy(dump_ksy(rt_spec)) == rt_spec

    # Trailers preserved when messages is empty
    hdr_trailer_only = WireSpec(
        id="HdrTrlOnly",
        title="Header + Trailer Only",
        transport="udp",
        default_port=9091,
        endian=Endian.LE,
        framing="datagram",
        header_fields=[FieldSpec(id="seq", kind=ScalarKind.U16, role="seq")],
        trailer_fields=[FieldSpec(id="checksum_crc32", kind=ScalarKind.U32, role="crc32")],
        messages=[],
    )
    reloaded_ht = load_ksy(dump_ksy(hdr_trailer_only))
    assert reloaded_ht == hdr_trailer_only
    assert len(reloaded_ht.trailer_fields) == 1


def test_tcp_ooo_preserves_turns_stream_order_and_state_machine() -> None:
    # Build 4 TCP frames: c2s f1 (op 1), s2c f2 (op 2), c2s f3 (op 3), s2c f4 (op 2)
    f1 = b"WP" + struct.pack("<HBI", 9, 1, 100)
    f2 = b"WP" + struct.pack("<HBI", 9, 2, 200)
    f3 = b"WP" + struct.pack("<HBI", 9, 3, 300)
    f4 = b"WP" + struct.pack("<HBI", 9, 2, 400)

    c_ip, c_port = "10.0.0.1", 50000
    s_ip, s_port = "10.0.0.2", 9000

    # Deliver c2s f3 BEFORE c2s f1 in capture timestamps (out-of-order TCP segments)
    pkts = [
        (100, build_ethernet_ipv4_tcp(c_ip, c_port, s_ip, s_port, 1000, 0x02, b"")),
        (110, build_ethernet_ipv4_tcp(s_ip, s_port, c_ip, c_port, 5000, 0x12, b"")),
        (150, build_ethernet_ipv4_tcp(c_ip, c_port, s_ip, s_port, 1001 + len(f1), 0x18, f3)),
        (300, build_ethernet_ipv4_tcp(c_ip, c_port, s_ip, s_port, 1001, 0x18, f1)),
        (350, build_ethernet_ipv4_tcp(s_ip, s_port, c_ip, c_port, 5001, 0x18, f2)),
        (450, build_ethernet_ipv4_tcp(s_ip, s_port, c_ip, c_port, 5001 + len(f2), 0x18, f4)),
    ]
    flows = reassemble_flows(read_pcap_bytes(write_classic_pcap(pkts)))
    assert len(flows) == 1
    fl = flows[0]
    assert fl.c2s_stream == f1 + f3
    assert b"".join(t.data for t in fl.turns if t.direction == "c2s") == fl.c2s_stream
    assert b"".join(t.data for t in fl.turns if t.direction == "s2c") == fl.s2c_stream
    # Timestamps across merged turns must be non-decreasing
    assert [t.ts_us for t in fl.turns] == sorted(t.ts_us for t in fl.turns)

    spec, oracle = infer_wirespec(flows, protocol_id="ooo_proto")
    assert oracle.passed is True
    # f1 (client_hello, op=1) precedes f3 (op=3) in stream order -> first c2s opcode must be 1
    by_op = {m.opcode: m for m in spec.messages}
    assert by_op[1].name == "client_hello"
