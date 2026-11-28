from __future__ import annotations

import pytest

from wirespec.codegen_lua import generate_wireshark_lua
from wirespec.errors import ProtocolInferenceError, WireSpecError
from wirespec.infer import infer_wirespec
from wirespec.models import Endian, FieldSpec, MessageSpec, ScalarKind, WireSpec
from wirespec.oracle import dissect_frame_py, reassemble_and_dissect_stream, verify_wirespec
from wirespec.pcap_reader import FlowSession, FlowTurn, read_pcap_bytes, reassemble_flows
from wirespec.synthetic_pcaps import (
    game_net_spec,
    iot_sensor_spec,
    make_demo_captures,
)


def test_infer_game_net_pcapng_and_oracle() -> None:
    captures = make_demo_captures()
    flows = reassemble_flows(read_pcap_bytes(captures["game_net.pcapng"]))
    spec, oracle = infer_wirespec(flows, protocol_id="game_net")

    assert spec.transport == "tcp"
    assert spec.framing == "length_prefix"
    assert spec.endian == Endian.LE
    assert spec.default_port == 27015

    roles = {hf.role for hf in spec.header_fields}
    assert {"magic", "length", "opcode", "seq"}.issubset(roles)
    assert len(spec.trailer_fields) == 1
    assert spec.trailer_fields[0].role == "crc32"

    assert len(spec.messages) == 4
    by_op = {m.opcode: m for m in spec.messages}
    assert by_op[0x01].name == "client_hello"
    assert [f.kind for f in by_op[0x01].fields] == [
        ScalarKind.U32,
        ScalarKind.U8,
        ScalarKind.STR,
    ]
    assert by_op[0x02].name == "server_welcome"
    assert [f.kind for f in by_op[0x02].fields] == [ScalarKind.U32, ScalarKind.F32]
    assert by_op[0x03].name == "pos_sync"
    assert [f.kind for f in by_op[0x03].fields] == [
        ScalarKind.F32,
        ScalarKind.F32,
        ScalarKind.F32,
    ]
    assert by_op[0x04].name == "ping_ack"
    assert [f.kind for f in by_op[0x04].fields] == [ScalarKind.U32]

    edge_pairs = {(e.src_msg, e.dst_msg) for e in spec.state_edges}
    assert ("client_hello", "server_welcome") in edge_pairs
    assert ("server_welcome", "pos_sync") in edge_pairs
    assert ("pos_sync", "ping_ack") in edge_pairs

    assert oracle.passed is True
    assert oracle.gate1_passed is True
    assert oracle.gate2_passed is True
    assert oracle.gate3_passed is True
    assert oracle.reassembly_pass_rate == 1.0
    assert oracle.coverage_rate == 1.0
    assert oracle.lua_integrity_rate == 1.0
    assert oracle.score >= 90.0


def test_infer_iot_sensor_pcap_and_oracle() -> None:
    captures = make_demo_captures()
    flows = reassemble_flows(read_pcap_bytes(captures["iot_sensor.pcap"]))
    spec, oracle = infer_wirespec(flows, protocol_id="iot_sensor")

    assert spec.transport == "udp"
    assert spec.framing == "datagram"
    assert spec.endian == Endian.BE
    assert spec.default_port == 5683
    assert len(spec.messages) == 3

    by_op = {m.opcode: m for m in spec.messages}
    assert [f.kind for f in by_op[0x12].fields] == [ScalarKind.F32, ScalarKind.U16]

    assert oracle.passed is True
    assert oracle.reassembly_pass_rate == 1.0
    assert oracle.score >= 90.0


def test_canonical_specs_pass_100_trial_fuzzer() -> None:
    captures = make_demo_captures()
    g_flows = reassemble_flows(read_pcap_bytes(captures["game_net.pcapng"]))
    g_res = verify_wirespec(game_net_spec(), g_flows, trials=100)
    assert g_res.passed is True
    assert g_res.score == 100.0
    assert g_res.reassembly_pass_rate == 1.0

    i_flows = reassemble_flows(read_pcap_bytes(captures["iot_sensor.pcap"]))
    i_res = verify_wirespec(iot_sensor_spec(), i_flows, trials=100)
    assert i_res.passed is True
    assert i_res.score == 100.0

    # Also verify standalone without flows (synthesized multi-PDU stream)
    synth_res = verify_wirespec(game_net_spec(), (), trials=100)
    assert synth_res.passed is True
    assert synth_res.score == 100.0


def test_lua_codegen_endianness_and_gate2_rejection() -> None:
    le_spec = game_net_spec()
    le_lua = generate_wireshark_lua(le_spec)
    assert "dissect_tcp_pdus(" in le_lua
    assert "subtree:add_le(f_header_payload_len," in le_lua
    assert "subtree:add_le(f_trailer_checksum_crc32," in le_lua

    be_spec = iot_sensor_spec()
    be_lua = generate_wireshark_lua(be_spec)
    assert "dissect_tcp_pdus(" not in be_lua
    assert "subtree:add(f_header_seq," in be_lua
    assert "subtree:add_le(" not in be_lua

    # Mutate LE lua to use big-endian add() instead of add_le() -> Gate 2 must fail!
    bad_lua = le_lua.replace(
        "subtree:add_le(f_header_payload_len,", "subtree:add(f_header_payload_len,"
    )
    res = verify_wirespec(le_spec, (), lua_code=bad_lua, trials=10)
    assert res.gate2_passed is False
    assert res.passed is False


def test_oracle_rejects_corrupted_crc_and_passthrough_schema() -> None:
    captures = make_demo_captures()
    g_flows = reassemble_flows(read_pcap_bytes(captures["game_net.pcapng"]))
    spec = game_net_spec()

    # Corrupt 1 byte of reassembled stream -> CRC mismatch
    corrupted = bytearray(g_flows[0].c2s_stream)
    corrupted[8] ^= 0xFF
    with pytest.raises(WireSpecError):
        reassemble_and_dissect_stream(spec, [bytes(corrupted)])

    with pytest.raises(WireSpecError):
        dissect_frame_py(spec, b"XX\x00\x00\x01\x00\x01\x00\x00\x00\x00")

    # Untyped bytes(eos) passthrough schema must fail Gate 1 when flows present
    passthrough = WireSpec(
        id="pass_proto",
        transport="tcp",
        default_port=27015,
        endian=Endian.LE,
        framing="length_prefix",
        header_fields=spec.header_fields,
        trailer_fields=spec.trailer_fields,
        enums=spec.enums,
        messages=[
            MessageSpec(
                opcode=m.opcode,
                name=m.name,
                fields=[FieldSpec(id="blob", kind=ScalarKind.BYTES, size="eos")],
            )
            for m in spec.messages
        ],
    )
    res = verify_wirespec(passthrough, g_flows, trials=10)
    assert res.gate1_passed is False
    assert res.passed is False


def test_infer_errors() -> None:
    with pytest.raises(ProtocolInferenceError):
        infer_wirespec([])

    garbage_flow = FlowSession(
        transport="tcp",
        client_endpoint=("1.1.1.1", 12345),
        server_endpoint=("2.2.2.2", 9000),
        c2s_stream=b"\x13\x99\x42\x77\x01\xfe\xdc",
        s2c_stream=b"\x91\x82\x73",
        turns=[FlowTurn(direction="c2s", ts_us=100, data=b"\x13\x99\x42\x77\x01\xfe\xdc")],
    )
    with pytest.raises(ProtocolInferenceError):
        infer_wirespec([garbage_flow])


def test_infer_variable_strz_and_mixed_transport_and_header_ref() -> None:
    import struct

    # 1. TCP stream with variable-length strz payloads + mixed unrelated UDP flow
    frames = []
    for idx, (op, msg) in enumerate(
        [(1, b"alice\x00"), (2, b"bob_player\x00"), (1, b"charlie\x00"), (2, b"dave\x00")]
    ):
        total = 2 + 1 + 2 + len(msg)
        frames.append(struct.pack(">HBH", total, op, idx) + msg)

    tcp_flow = FlowSession(
        transport="tcp",
        client_endpoint=("10.0.0.1", 50000),
        server_endpoint=("10.0.0.2", 8080),
        c2s_stream=frames[0] + frames[2],
        s2c_stream=frames[1] + frames[3],
        turns=[
            FlowTurn("c2s", 100, frames[0]),
            FlowTurn("s2c", 200, frames[1]),
            FlowTurn("c2s", 300, frames[2]),
            FlowTurn("s2c", 400, frames[3]),
        ],
    )
    udp_noise = FlowSession(
        transport="udp",
        client_endpoint=("10.0.0.1", 55555),
        server_endpoint=("8.8.8.8", 53),
        c2s_stream=b"dns_query",
        s2c_stream=b"dns_resp",
        turns=[FlowTurn("c2s", 50, b"dns_query")],
    )
    spec, oracle = infer_wirespec([tcp_flow, udp_noise], protocol_id="strz_tcp")
    assert spec.transport == "tcp"
    assert spec.endian == Endian.BE
    assert all(m.fields == [FieldSpec(id="text", kind=ScalarKind.STRZ)] for m in spec.messages)
    assert oracle.passed is True
    assert oracle.score == 100.0

    # 2. Message field referencing header length field passes Oracle Gate 3
    hdr_ref_spec = WireSpec(
        id="hdr_ref_proto",
        transport="tcp",
        default_port=9001,
        endian=Endian.LE,
        framing="length_prefix",
        header_fields=[
            FieldSpec(id="total_len", kind=ScalarKind.U8, role="length", length_bias=0),
            FieldSpec(id="opcode", kind=ScalarKind.U8, role="opcode"),
            FieldSpec(id="txt_len", kind=ScalarKind.U8),
        ],
        messages=[
            MessageSpec(
                opcode=1,
                name="chat",
                fields=[FieldSpec(id="txt", kind=ScalarKind.STR, size="txt_len")],
            )
        ],
    )
    res = verify_wirespec(hdr_ref_spec, trials=20)
    assert res.passed is True
    assert res.score == 100.0


def test_oracle_contents_only_bytes_bias_error_strz_header_empty_spec_and_nan() -> None:
    import math
    import struct

    # 1. Contents-only BYTES (size=None) in TCP & UDP dissects cleanly
    tcp_magic_none = WireSpec(
        id="magic_none_tcp",
        transport="tcp",
        default_port=9200,
        endian=Endian.LE,
        framing="length_prefix",
        header_fields=[
            FieldSpec(id="magic", kind=ScalarKind.BYTES, contents=[0x57, 0x50], role="magic"),
            FieldSpec(id="plen", kind=ScalarKind.U16, role="length", length_bias=5),
            FieldSpec(id="op", kind=ScalarKind.U8, role="opcode"),
        ],
        messages=[
            MessageSpec(opcode=1, name="ping", fields=[FieldSpec(id="val", kind=ScalarKind.U32)])
        ],
    )
    res_mn = verify_wirespec(tcp_magic_none, trials=20)
    assert res_mn.passed is True
    assert res_mn.score == 100.0

    # 2. length_bias > total_len fails Gate 3 gracefully (never uncaught struct.error)
    bad_bias = WireSpec(
        id="bad_bias",
        transport="tcp",
        default_port=9201,
        endian=Endian.LE,
        framing="length_prefix",
        header_fields=[
            FieldSpec(id="plen", kind=ScalarKind.U16, role="length", length_bias=100),
            FieldSpec(id="op", kind=ScalarKind.U8, role="opcode"),
        ],
        messages=[
            MessageSpec(opcode=1, name="tiny", fields=[FieldSpec(id="x", kind=ScalarKind.U8)])
        ],
    )
    res_bb = verify_wirespec(bad_bias, trials=10)
    assert res_bb.passed is False
    assert res_bb.gate3_passed is False
    assert any("Cannot encode length field" in f for f in res_bb.failures)

    # 3. STRZ in header_fields & I8 seq synthesize cleanly without double-NUL or struct.error
    strz_hdr = WireSpec(
        id="strz_hdr",
        transport="udp",
        default_port=9202,
        endian=Endian.LE,
        framing="datagram",
        header_fields=[
            FieldSpec(id="tag", kind=ScalarKind.STRZ),
            FieldSpec(id="seq", kind=ScalarKind.I8, role="seq"),
            FieldSpec(id="op", kind=ScalarKind.U8, role="opcode"),
        ],
        messages=[
            MessageSpec(opcode=1, name="hello", fields=[FieldSpec(id="v", kind=ScalarKind.U16)])
        ],
    )
    res_sh = verify_wirespec(strz_hdr, trials=10)
    assert res_sh.passed is True
    assert res_sh.score == 100.0

    # 4. Empty messages + empty flows verifies synthetic header-only frames (never frames_checked=0 pass)
    hdr_only = WireSpec(
        id="hdr_only",
        transport="udp",
        default_port=9203,
        endian=Endian.LE,
        framing="datagram",
        header_fields=[
            FieldSpec(id="magic", kind=ScalarKind.BYTES, contents=[0xAA, 0x55], role="magic"),
            FieldSpec(id="seq", kind=ScalarKind.U16, role="seq"),
        ],
        messages=[],
    )
    res_ho = verify_wirespec(hdr_only, (), trials=10)
    assert res_ho.frames_checked == 6
    assert res_ho.passed is True

    # 5. Gate 2 uses word boundaries for ProtoField registration (substring FP rejected)
    sub_spec = WireSpec(
        id="sub_proto",
        transport="udp",
        default_port=9204,
        endian=Endian.LE,
        framing="datagram",
        header_fields=[
            FieldSpec(id="len", kind=ScalarKind.U8),
            FieldSpec(id="len_extra", kind=ScalarKind.U8),
        ],
    )
    lua_ok = generate_wireshark_lua(sub_spec)
    lua_missing = lua_ok.replace("    f_header_len,\n", "")
    res_g2 = verify_wirespec(sub_spec, (), lua_code=lua_missing, trials=5)
    assert res_g2.gate2_passed is False
    assert res_g2.passed is False

    # 6. Gate 1 filters flows by spec.transport (mixed TCP + UDP noise passes; wrong-only fails)
    captures = make_demo_captures()
    g_flows = reassemble_flows(read_pcap_bytes(captures["game_net.pcapng"]))
    udp_noise = FlowSession(
        transport="udp",
        client_endpoint=("10.0.0.1", 55555),
        server_endpoint=("8.8.8.8", 53),
        c2s_stream=b"dns_query",
        s2c_stream=b"",
        turns=[FlowTurn("c2s", 50, b"dns_query")],
    )
    res_mixed = verify_wirespec(game_net_spec(), [*g_flows, udp_noise], trials=10)
    assert res_mixed.gate1_passed is True
    assert res_mixed.passed is True
    res_wrong_transport = verify_wirespec(game_net_spec(), [udp_noise], trials=10)
    assert res_wrong_transport.gate1_passed is False
    assert res_wrong_transport.passed is False

    # 7. Gate 3 handles IEEE-754 NaN floats without false mismatch
    nan_spec = WireSpec(
        id="nan_proto",
        transport="udp",
        default_port=9205,
        endian=Endian.LE,
        framing="datagram",
        header_fields=[FieldSpec(id="op", kind=ScalarKind.U8, role="opcode")],
        messages=[
            MessageSpec(opcode=1, name="sample", fields=[FieldSpec(id="v", kind=ScalarKind.F32)])
        ],
    )
    nan_pkt = struct.pack("<Bf", 1, float("nan"))
    nan_flow = FlowSession(
        transport="udp",
        client_endpoint=("1.1.1.1", 10000),
        server_endpoint=("2.2.2.2", 9205),
        c2s_stream=nan_pkt,
        s2c_stream=b"",
        turns=[FlowTurn("c2s", 100, nan_pkt)],
    )
    res_nan = verify_wirespec(nan_spec, [nan_flow], trials=15)
    assert math.isnan(dissect_frame_py(nan_spec, nan_pkt)["values"]["v"])
    assert res_nan.passed is True
    assert res_nan.score == 100.0


def test_infer_bias_mlen_le_u32_seq_and_f32_exponent_band() -> None:
    import struct

    from wirespec.infer import _looks_like_f32

    # 1. bias == mlen (2-byte magic + u16 length counting everything after magic)
    b2_f1 = b"WP" + struct.pack("<HBI", 7, 1, 100)
    b2_f2 = b"WP" + struct.pack("<HBII", 11, 2, 200, 201)
    b2_f3 = b"WP" + struct.pack("<HBI", 7, 1, 300)
    b2_f4 = b"WP" + struct.pack("<HBII", 11, 2, 400, 401)
    fl_b2 = FlowSession(
        transport="tcp",
        client_endpoint=("1.1.1.1", 50000),
        server_endpoint=("2.2.2.2", 9000),
        c2s_stream=b2_f1 + b2_f3,
        s2c_stream=b2_f2 + b2_f4,
        turns=[
            FlowTurn("c2s", 100, b2_f1),
            FlowTurn("s2c", 200, b2_f2),
            FlowTurn("c2s", 300, b2_f3),
            FlowTurn("s2c", 400, b2_f4),
        ],
    )
    sp_b2, ora_b2 = infer_wirespec([fl_b2], protocol_id="bias_mlen")
    assert ora_b2.passed is True
    assert sp_b2.header_fields[0].role == "magic"
    assert sp_b2.header_fields[0].contents == [0x57, 0x50]
    len_f = next(hf for hf in sp_b2.header_fields if hf.role == "length")
    assert len_f.length_bias == 2

    # 2. LE u32 sequence number must be inferred as U32 (not U16 stranding 2 zero bytes)
    u32_frames = [
        b"WP" + struct.pack("<HBIf", 13, 1, 1, 12.5),
        b"WP" + struct.pack("<HBIff", 17, 2, 2, 1.5, 2.5),
        b"WP" + struct.pack("<HBIf", 13, 1, 3, 14.0),
        b"WP" + struct.pack("<HBIff", 17, 2, 4, 3.5, 4.5),
    ]
    fl_u32 = FlowSession(
        transport="tcp",
        client_endpoint=("1.1.1.1", 50001),
        server_endpoint=("2.2.2.2", 9001),
        c2s_stream=u32_frames[0] + u32_frames[2],
        s2c_stream=u32_frames[1] + u32_frames[3],
        turns=[
            FlowTurn("c2s", 100, u32_frames[0]),
            FlowTurn("s2c", 200, u32_frames[1]),
            FlowTurn("c2s", 300, u32_frames[2]),
            FlowTurn("s2c", 400, u32_frames[3]),
        ],
    )
    sp_u32, ora_u32 = infer_wirespec([fl_u32], protocol_id="u32_seq")
    assert ora_u32.passed is True
    seq_f = next(hf for hf in sp_u32.header_fields if hf.role == "seq")
    assert seq_f.kind == ScalarKind.U32
    by_op = {m.opcode: m for m in sp_u32.messages}
    assert [f.kind for f in by_op[1].fields] == [ScalarKind.F32]
    assert [f.kind for f in by_op[2].fields] == [ScalarKind.F32, ScalarKind.F32]

    # 3. Blueprint f32 exponent band 100..155 accepts small floats (exp=110) and rejects 0xCAFEBABE
    small_floats = [struct.pack("<f", 1e-5), struct.pack("<f", 2.5e-6)]
    assert _looks_like_f32(small_floats, Endian.LE) is True
    assert _looks_like_f32([struct.pack("<I", 0xCAFEBABE)], Endian.LE) is False
