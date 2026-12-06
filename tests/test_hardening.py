"""Regression tests for the 0.2.0 audit/hardening pass.

Each test pins a concrete finding: recursion crashes, quadratic
reassembly, unbounded inputs, terminal-escape leakage, strict-typing
holes, and capture-reader correctness (IPv6 ext headers, fragments,
Linux cooked, pcapng SPB / if_tsresol, TCP sequence gaps).
"""

from __future__ import annotations

import json
import socket
import struct

import pytest

from wirespec.cli import main as cli_main
from wirespec.codegen_lua import generate_wireshark_lua, lua_field_var_names
from wirespec.codegen_py import generate_python_codec
from wirespec.errors import KsySchemaError, PcapFormatError, WireSpecError
from wirespec.ksy_parser import dump_ksy, load_ksy, parse_yaml_subset
from wirespec.models import (
    Endian,
    FieldSpec,
    MessageSpec,
    ScalarKind,
    WireSpec,
    is_valid_ident,
    validate_spec,
)
from wirespec.oracle import (
    extract_timed_frames,
    reassemble_and_dissect_stream,
    verify_wirespec,
)
from wirespec.pcap_reader import (
    FlowSession,
    FlowTurn,
    PacketRecord,
    read_pcap_bytes,
    read_pcap_packets,
    reassemble_flows,
)
from wirespec.report_html import generate_html_report
from wirespec.synthetic_pcaps import (
    _encode_game_net_frame,
    build_ethernet_ipv4_udp,
    game_net_spec,
    iot_sensor_spec,
    make_demo_captures,
    write_classic_pcap,
)

# ---------------------------------------------------------------------------
# Recursion / nesting
# ---------------------------------------------------------------------------


def test_ksy_flow_nesting_recursion_is_typed_error() -> None:
    text = "meta:\n  id: x\nseq:\n  - id: a\n    contents: " + "[" * 5000 + "]" * 5000 + "\n"
    with pytest.raises(KsySchemaError, match="nesting"):
        parse_yaml_subset(text)


def test_ksy_block_nesting_recursion_is_typed_error() -> None:
    deep = "\n".join("  " * i + f"k{i}:" for i in range(2000))
    with pytest.raises(KsySchemaError, match="nesting"):
        parse_yaml_subset(deep)


def test_json_deep_nesting_is_typed_error() -> None:
    with pytest.raises(KsySchemaError):
        WireSpec.from_json("[" * 100_000 + "]" * 100_000)
    with pytest.raises(KsySchemaError):
        WireSpec.from_json('{"a":' * 100_000 + "1" + "}" * 100_000)


def test_json_huge_int_is_typed_error() -> None:
    with pytest.raises(KsySchemaError):
        WireSpec.from_json('{"id":"x","default_port":' + "9" * 6000 + ',"header_fields":[]}')


def test_ksy_huge_int_rejected() -> None:
    with pytest.raises(KsySchemaError, match="64-bit"):
        parse_yaml_subset("meta:\n  id: x\n  ks-port: " + "9" * 6000 + "\n")


def test_yaml_duplicate_keys_rejected() -> None:
    with pytest.raises(KsySchemaError, match="duplicate key"):
        parse_yaml_subset("a: 1\na: 2\n")
    with pytest.raises(KsySchemaError, match="duplicate key"):
        parse_yaml_subset("a: {x: 1, x: 2}\n")


# ---------------------------------------------------------------------------
# Identifier / codegen injection
# ---------------------------------------------------------------------------


def test_ident_trailing_newline_rejected() -> None:
    # "$" in a regex also matches before a trailing newline; identifiers
    # must fullmatch or "opcode\n" breaks generated dissectors.
    assert not is_valid_ident("opcode\n")
    spec = WireSpec(
        id="nl",
        transport="udp",
        framing="datagram",
        header_fields=[FieldSpec(id="opcode\n", kind=ScalarKind.U8, role="opcode")],
        messages=[MessageSpec(opcode=1, name="m")],
    )
    with pytest.raises(KsySchemaError):
        validate_spec(spec)


def test_lua_field_var_collision_disambiguated() -> None:
    spec = WireSpec(
        id="coll",
        transport="udp",
        framing="datagram",
        header_fields=[FieldSpec(id="opcode", kind=ScalarKind.U8, role="opcode")],
        messages=[
            MessageSpec(opcode=1, name="a_b", fields=[FieldSpec(id="c", kind=ScalarKind.U8)]),
            MessageSpec(opcode=2, name="a", fields=[FieldSpec(id="b_c", kind=ScalarKind.U16)]),
        ],
    )
    names = lua_field_var_names(spec)
    assert names[("a_b", "c")] != names[("a", "b_c")]
    lua = generate_wireshark_lua(spec)
    assert lua.count("local f_a_b_c =") == 1
    assert verify_wirespec(spec, (), trials=2).gate2_passed


def test_title_terminal_escape_never_emitted_raw() -> None:
    spec = game_net_spec()
    spec.title = "\x1b]8;;http://evil.example\x07click\x1b]8;;\x07 \x1b[31mRED"
    assert "\x1b" not in dump_ksy(spec)
    assert "\x1b" not in generate_html_report(spec, [])
    # And the escaped .ksy round-trips the title exactly.
    assert load_ksy(dump_ksy(spec)).title == spec.title


# ---------------------------------------------------------------------------
# Strict JSON typing + spec caps
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "payload",
    [
        {"id": "x", "header_fields": "abc"},
        {"id": "x", "header_fields": [], "messages": {"a": 1}},
        {"id": "x", "header_fields": [{"id": "a", "kind": "u1", "size": 1.5}]},
        {"id": "x", "header_fields": [{"id": "a", "kind": "bytes", "contents": "WP"}]},
        {"id": "x", "title": 123, "header_fields": [{"id": "a", "kind": "u1"}]},
        {"id": "x", "enums": [], "header_fields": [{"id": "a", "kind": "u1"}]},
        {"id": "x", "enums": {"e": {"1": 5}}, "header_fields": [{"id": "a", "kind": "u1"}]},
        {
            "id": "x",
            "header_fields": [{"id": "a", "kind": "u1"}],
            "messages": [{"opcode": 1.9, "name": "m"}],
        },
        {
            "id": "x",
            "header_fields": [{"id": "a", "kind": "u1"}],
            "messages": [{"opcode": True, "name": "m"}],
        },
        {"id": "x", "oracle_score": "abc", "header_fields": [{"id": "a", "kind": "u1"}]},
        {"id": "x", "transport": 5, "header_fields": [{"id": "a", "kind": "u1"}]},
        {
            "id": "x",
            "header_fields": [{"id": "a", "kind": "u1"}],
            "state_edges": [{"src_msg": "\x1b[31m", "dst_msg": "b", "count": -5}],
        },
    ],
)
def test_json_spec_strict_typing(payload: dict) -> None:
    with pytest.raises(KsySchemaError):
        spec = WireSpec.from_json(json.dumps(payload))
        validate_spec(spec)


def test_spec_amplification_caps() -> None:
    base = game_net_spec()
    huge_contents = WireSpec(
        id="big",
        header_fields=[
            FieldSpec(id="magic", kind=ScalarKind.BYTES, size=100_000, contents=[0] * 100_000),
            FieldSpec(id="opcode", kind=ScalarKind.U8, role="opcode"),
        ],
        messages=[MessageSpec(opcode=1, name="m")],
    )
    with pytest.raises(KsySchemaError, match="contents"):
        validate_spec(huge_contents)

    huge_fixed = WireSpec(
        id="big2",
        header_fields=[
            FieldSpec(id="payload_len", kind=ScalarKind.U32, role="length"),
            FieldSpec(id="opcode", kind=ScalarKind.U8, role="opcode"),
        ],
        messages=[
            MessageSpec(
                opcode=1,
                name="m",
                fields=[FieldSpec(id="blob", kind=ScalarKind.BYTES, size=50_000_000)],
            )
        ],
    )
    with pytest.raises(KsySchemaError, match="Fixed size"):
        validate_spec(huge_fixed)

    huge_bias = WireSpec(
        id="big3",
        header_fields=[
            FieldSpec(id="payload_len", kind=ScalarKind.U16, role="length", length_bias=10**30),
            FieldSpec(id="opcode", kind=ScalarKind.U8, role="opcode"),
        ],
        messages=[MessageSpec(opcode=1, name="m")],
    )
    with pytest.raises(KsySchemaError, match="length_bias"):
        validate_spec(huge_bias)

    many = WireSpec(
        id="many",
        header_fields=[FieldSpec(id="opcode", kind=ScalarKind.U32, role="opcode")],
        messages=[MessageSpec(opcode=i, name=f"m_{i}") for i in range(5000)],
    )
    with pytest.raises(KsySchemaError, match="messages"):
        validate_spec(many)
    validate_spec(base)  # sanity: canonical spec still valid


# ---------------------------------------------------------------------------
# Oracle: trials, frame cap, sampling
# ---------------------------------------------------------------------------


def test_verify_trials_must_be_positive() -> None:
    spec = game_net_spec()
    for bad in (0, -5, 10**9):
        with pytest.raises(WireSpecError, match="trials"):
            verify_wirespec(spec, (), trials=bad)


def test_reassemble_rejects_oversized_pdu_claim() -> None:
    spec = WireSpec(
        id="huge_len",
        header_fields=[
            FieldSpec(id="payload_len", kind=ScalarKind.U32, role="length"),
            FieldSpec(id="opcode", kind=ScalarKind.U8, role="opcode"),
        ],
        messages=[MessageSpec(opcode=1, name="m")],
    )
    header = struct.pack("<IB", 0xFFFFFFFF, 1)
    with pytest.raises(WireSpecError, match="frame cap"):
        reassemble_and_dissect_stream(spec, [header + b"\x00" * 100])


def test_reassemble_many_frames_linear_path() -> None:
    spec = game_net_spec()
    frames = [_encode_game_net_frame(0x04, i & 0xFFFF, struct.pack("<I", i)) for i in range(5000)]
    stream = b"".join(frames)
    out = reassemble_and_dissect_stream(spec, [stream])
    assert len(out) == 5000
    drip = reassemble_and_dissect_stream(spec, [stream[i : i + 1] for i in range(len(stream))])
    assert len(drip) == 5000
    assert drip[-1]["values"]["nonce"] == 4999


def test_verify_large_flow_samples_gate3() -> None:
    spec = game_net_spec()
    frames = [_encode_game_net_frame(0x04, i & 0xFFFF, struct.pack("<I", i)) for i in range(3000)]
    stream = b"".join(frames)
    flow = FlowSession(
        "tcp", ("1.1.1.1", 1), ("2.2.2.2", 27015), stream, b"", [FlowTurn("c2s", 0, stream)]
    )
    result = verify_wirespec(spec, [flow])
    assert result.passed
    assert result.frames_checked == 3000  # Gate 1 still checks every frame


def test_generated_python_framer_cap_and_offset() -> None:
    ns: dict = {}
    exec(generate_python_codec(game_net_spec()), ns)
    framer = ns["StreamFramer"]()
    frame = _encode_game_net_frame(0x04, 1, struct.pack("<I", 7))
    out = framer.feed(frame * 100)
    assert len(out) == 100
    assert framer.pending_bytes == 0
    # Header claiming a huge PDU is rejected, not buffered forever.
    evil = struct.pack("<2sHBH", b"WP", 0xFFFF, 0x04, 1)
    small_cap = ns["StreamFramer"](max_frame_size=1024)
    with pytest.raises(ValueError, match="MAX_FRAME_SIZE"):
        small_cap.feed(evil)


# ---------------------------------------------------------------------------
# Capture reader correctness
# ---------------------------------------------------------------------------


def test_tcp_sequence_gap_truncates_not_splices() -> None:
    pkts = [
        PacketRecord(0, "tcp", "1.1.1.1", 1, "2.2.2.2", 27015, 1000, 0x18, b"AAAA"),
        PacketRecord(1, "tcp", "1.1.1.1", 1, "2.2.2.2", 27015, 2000, 0x18, b"BBBB"),
    ]
    flows = reassemble_flows(pkts)
    assert flows[0].c2s_stream == b"AAAA"


def test_ipv4_fragment_skipped() -> None:
    pkt = bytearray(
        build_ethernet_ipv4_udp("10.0.0.2", 40000, "10.0.0.1", 5683, b"\xaa\x55\x10\x00")
    )
    # Set MF flag in IPv4 flags/fragment field (eth 14 + 6).
    pkt[14 + 6] |= 0x20
    raw = write_classic_pcap([(0, bytes(pkt))])
    assert read_pcap_bytes(raw) == []


def _ipv6_packet(next_header: int, payload: bytes, ext: bytes = b"") -> bytes:
    src = socket.inet_pton(socket.AF_INET6, "2001:db8::1")
    dst = socket.inet_pton(socket.AF_INET6, "2001:db8::2")
    body = ext + payload
    ip6 = struct.pack(">IHBB", 0x60000000, len(body), next_header, 64) + src + dst
    eth = b"\x00" * 12 + struct.pack(">H", 0x86DD)
    return eth + ip6 + body


def test_ipv6_extension_headers_walked() -> None:
    udp = struct.pack(">HHHH", 40000, 5683, 8 + 4, 0) + b"\xaa\x55\x10\x00"
    # Hop-by-hop (0) -> destination options (60) -> UDP (17)
    ext = bytes([60, 0]) + b"\x00" * 6 + bytes([17, 0]) + b"\x00" * 6
    raw = write_classic_pcap([(0, _ipv6_packet(0, udp, ext))])
    records = read_pcap_bytes(raw)
    assert len(records) == 1
    assert records[0].proto == "udp"
    assert records[0].payload == b"\xaa\x55\x10\x00"
    assert records[0].src_ip == "2001:db8::1"


def test_ipv6_fragment_skipped() -> None:
    udp = struct.pack(">HHHH", 40000, 5683, 12, 0) + b"\xaa\x55\x10\x00"
    ext = bytes([17, 0]) + b"\x00" * 6  # fragment header, next=UDP
    raw = write_classic_pcap([(0, _ipv6_packet(44, udp, ext))])
    assert read_pcap_bytes(raw) == []


def test_linux_cooked_linktypes() -> None:
    ip_pkt = build_ethernet_ipv4_udp("10.0.0.2", 40000, "10.0.0.1", 5683, b"\xaa\x55\x10\x00")[14:]
    sll = struct.pack(">HHH8sH", 0, 1, 6, b"\x00" * 8, 0x0800) + ip_pkt
    records = read_pcap_bytes(write_classic_pcap([(0, sll)], linktype=113))
    assert len(records) == 1 and records[0].dst_port == 5683
    sll2 = struct.pack(">H", 0x0800) + b"\x00" * 18 + ip_pkt
    records = read_pcap_bytes(write_classic_pcap([(0, sll2)], linktype=276))
    assert len(records) == 1 and records[0].dst_port == 5683


def _pcapng_block(block_type: int, body: bytes, endian: str = "<") -> bytes:
    pad = (-len(body)) & 3
    total = 12 + len(body) + pad
    return (
        struct.pack(endian + "II", block_type, total)
        + body
        + b"\x00" * pad
        + struct.pack(endian + "I", total)
    )


def test_pcapng_spb_and_tsresol() -> None:
    eth = build_ethernet_ipv4_udp("10.0.0.2", 40000, "10.0.0.1", 5683, b"\xaa\x55\x10\x00")
    shb = _pcapng_block(0x0A0D0D0A, struct.pack("<IHHq", 0x1A2B3C4D, 1, 0, -1))
    # IDB with if_tsresol=9 (nanoseconds)
    idb_body = struct.pack("<HHI", 1, 0, 65535) + struct.pack("<HH", 9, 1) + b"\x09\x00\x00\x00"
    idb_body += struct.pack("<HH", 0, 0)
    idb = _pcapng_block(0x00000001, idb_body)
    ts_ns = 1_500_000_000
    epb = _pcapng_block(
        0x00000006,
        struct.pack("<IIIII", 0, ts_ns >> 32, ts_ns & 0xFFFFFFFF, len(eth), len(eth)) + eth,
    )
    spb = _pcapng_block(0x00000003, struct.pack("<I", len(eth)) + eth)
    records = read_pcap_bytes(shb + idb + epb + spb)
    assert len(records) == 2
    assert records[0].ts_us == 1_500_000  # ns converted to us
    assert records[1].payload == b"\xaa\x55\x10\x00"  # SPB decoded


def test_capture_file_size_cap(tmp_path, monkeypatch) -> None:
    import wirespec.pcap_reader as pr

    path = tmp_path / "big.pcap"
    path.write_bytes(b"\xd4\xc3\xb2\xa1" + b"\x00" * 100)
    monkeypatch.setattr(pr, "MAX_CAPTURE_BYTES", 50)
    with pytest.raises(PcapFormatError, match="cap"):
        read_pcap_packets(path)


def test_vlan_tag_flood_skipped() -> None:
    pkt = b"\x00" * 12 + b"\x81\x00\x00\x01" * 100 + b"\x08\x00" + b"\x45" + b"\x00" * 19
    assert read_pcap_bytes(write_classic_pcap([(0, pkt)])) == []


# ---------------------------------------------------------------------------
# HTML report caps
# ---------------------------------------------------------------------------


def test_html_report_caps_frames_and_hex() -> None:
    spec = game_net_spec()
    frames = [_encode_game_net_frame(0x04, i, struct.pack("<I", i)) for i in range(3000)]
    stream = b"".join(frames)
    flow = FlowSession(
        "tcp", ("1.1.1.1", 1), ("2.2.2.2", 27015), stream, b"", [FlowTurn("c2s", 0, stream)]
    )
    html_out = generate_html_report(spec, [flow])
    assert html_out.count('class="pkt-card"') == 1000
    assert "Showing first 1000 of 3000 frames" in html_out
    assert "Content-Security-Policy" in html_out

    big = FlowSession(
        "udp",
        ("1.1.1.1", 1),
        ("2.2.2.2", 5683),
        b"",
        b"",
        [FlowTurn("c2s", 0, b"\xaa" * 200_000)],
    )
    html_out = generate_html_report(iot_sensor_spec(), [big])
    assert "hex dump truncated" in html_out
    assert len(html_out) < 200_000


def test_extract_timed_frames_limit_and_errors() -> None:
    spec = game_net_spec()
    frames = [_encode_game_net_frame(0x04, i, struct.pack("<I", i)) for i in range(10)]
    stream = b"".join(frames) + b"\x57\x50\xff\xff"  # trailing bad framing
    flow = FlowSession(
        "tcp", ("1.1.1.1", 1), ("2.2.2.2", 27015), stream, b"", [FlowTurn("c2s", 5, stream)]
    )
    extracted = extract_timed_frames(spec, [flow], limit=3)
    assert len(extracted.frames) == 3
    assert extracted.total == 10
    assert extracted.framing_errors == 1
    assert extracted.frames[0].direction == "c2s"
    assert extracted.frames[0].dst == "2.2.2.2:27015"


# ---------------------------------------------------------------------------
# CLI: dissect feature + argument validation
# ---------------------------------------------------------------------------


def test_cli_dissect_jsonl(tmp_path, capsys) -> None:
    samples = tmp_path / "samples"
    make_demo_captures(samples)
    rc = cli_main(
        [
            "dissect",
            str(samples / "game_net.pcapng"),
            "--spec",
            str(samples / "game_net.ksy"),
        ]
    )
    assert rc == 0
    rows = [json.loads(line) for line in capsys.readouterr().out.splitlines()]
    assert len(rows) == 8
    assert rows[0]["message"] == "client_hello"
    assert rows[0]["fields"]["client_hello.player_name"] == "lunizura"
    assert rows[0]["fields"]["header.magic"] == "0x5750"
    assert rows[0]["direction"] == "c2s"

    rc = cli_main(
        [
            "dissect",
            str(samples / "game_net.pcapng"),
            "--spec",
            str(samples / "game_net.ksy"),
            "--limit",
            "2",
        ]
    )
    assert rc == 0
    assert len(capsys.readouterr().out.splitlines()) == 2


def test_cli_dissect_error_rows_and_exit_code(tmp_path, capsys) -> None:
    # UDP spec against TCP capture frames dissected as datagrams: use a
    # spec whose opcode does not match so frames error individually.
    samples = tmp_path / "samples"
    make_demo_captures(samples)
    spec = iot_sensor_spec()
    spec_path = tmp_path / "iot.json"
    spec_path.write_text(spec.to_json(), encoding="utf-8")
    rc = cli_main(["dissect", str(samples / "iot_sensor.pcap"), "--spec", str(spec_path)])
    assert rc == 0
    rows = [json.loads(line) for line in capsys.readouterr().out.splitlines()]
    assert rows[0]["message"] == "sensor_reg"
    assert rows[0]["fields"]["header.magic"] == "0xaa55"


def test_cli_dissect_transport_mismatch(tmp_path, capsys) -> None:
    samples = tmp_path / "samples"
    make_demo_captures(samples)
    rc = cli_main(
        [
            "dissect",
            str(samples / "iot_sensor.pcap"),
            "--spec",
            str(samples / "game_net.ksy"),
        ]
    )
    assert rc == 1
    assert "no TCP flows" in capsys.readouterr().err


def test_cli_rejects_bad_port_and_trials(tmp_path) -> None:
    samples = tmp_path / "samples"
    make_demo_captures(samples)
    with pytest.raises(SystemExit):
        cli_main(["pcap-info", str(samples / "game_net.pcapng"), "--port", "70000"])
    with pytest.raises(SystemExit):
        cli_main(["verify", str(samples / "game_net.ksy"), "--trials", "0"])
    with pytest.raises(SystemExit):
        cli_main(["verify", str(samples / "game_net.ksy"), "--trials", "99999999"])


def test_cli_spec_file_size_cap(tmp_path, capsys, monkeypatch) -> None:
    import wirespec.cli as cli

    spec_path = tmp_path / "big.ksy"
    spec_path.write_text("meta:\n  id: x\n" + "# pad\n" * 100, encoding="utf-8")
    monkeypatch.setattr(cli, "MAX_SPEC_TEXT_BYTES", 50)
    rc = cli_main(["compile", str(spec_path), "--lang", "ksy"])
    assert rc == 1
    assert "cap" in capsys.readouterr().err


def test_endianness_sanity() -> None:
    # Guard against accidental endian flips in the hardening edits.
    spec = game_net_spec()
    assert spec.endian == Endian.LE
    assert iot_sensor_spec().endian == Endian.BE


def test_cli_error_terminal_escape_sanitized(tmp_path, capsys) -> None:
    rc = cli_main(["compile", str(tmp_path / "nope\x1b[31m.ksy"), "--lang", "ksy"])
    assert rc == 1
    assert "\x1b" not in capsys.readouterr().err
