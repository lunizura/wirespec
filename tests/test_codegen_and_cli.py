from __future__ import annotations

import json
import shutil
import struct
import subprocess
import sys
from pathlib import Path

import pytest

from wirespec.cli import main as cli_main
from wirespec.codegen_cpp import generate_cpp_dissector
from wirespec.codegen_py import generate_python_codec
from wirespec.models import Endian, FieldSpec, MessageSpec, ScalarKind, WireSpec
from wirespec.pcap_reader import read_flows
from wirespec.report_html import generate_html_report
from wirespec.synthetic_pcaps import (
    _encode_game_net_frame,
    game_net_spec,
    iot_sensor_spec,
    make_demo_captures,
)


def _find_vcvars64() -> Path | None:
    roots = [
        Path("C:/Program Files/Microsoft Visual Studio"),
        Path("C:/Program Files (x86)/Microsoft Visual Studio"),
    ]
    for root in roots:
        if not root.exists():
            continue
        matches = list(root.glob("*/*/VC/Auxiliary/Build/vcvars64.bat"))
        if matches:
            return matches[0]
    return None


def _compile_and_run_cpp20(tmp_path: Path, cpp_source: str) -> subprocess.CompletedProcess[str]:
    runner_cpp = tmp_path / "test_runner.cpp"
    runner_cpp.write_text(cpp_source, encoding="utf-8")
    exe_path = tmp_path / ("test_runner.exe" if sys.platform == "win32" else "test_runner")

    # Try g++ / clang++ first, verifying C++20 <span> support
    for compiler in ("g++", "clang++"):
        exe = shutil.which(compiler)
        if not exe:
            continue
        probe_cpp = tmp_path / "_probe.cpp"
        probe_exe = tmp_path / ("_probe.exe" if sys.platform == "win32" else "_probe")
        probe_cpp.write_text("#include <span>\nint main() { return 0; }\n", encoding="utf-8")
        probe_res = subprocess.run(
            [exe, "-std=c++20", str(probe_cpp), "-o", str(probe_exe)],
            capture_output=True,
            text=True,
        )
        if probe_res.returncode == 0:
            comp = subprocess.run(
                [
                    exe,
                    "-std=c++20",
                    "-O2",
                    "-Wall",
                    "-Wextra",
                    "-Werror",
                    str(runner_cpp),
                    "-o",
                    str(exe_path),
                ],
                capture_output=True,
                text=True,
            )
            assert comp.returncode == 0, f"{compiler} failed:\n{comp.stdout}\n{comp.stderr}"
            return subprocess.run([str(exe_path)], capture_output=True, text=True, check=True)

    # Try MSVC on Windows
    vcvars = _find_vcvars64()
    if sys.platform == "win32" and (vcvars is not None or shutil.which("cl")):
        build_bat = tmp_path / "build_msvc.bat"
        lines = ["@echo off"]
        if vcvars is not None:
            lines.append(f'call "{vcvars}" >nul')
        lines.append(f'cl /nologo /std:c++latest /O2 /EHsc /W4 /WX /Fe:"{exe_path}" "{runner_cpp}"')
        build_bat.write_text("\r\n".join(lines) + "\r\n", encoding="utf-8")
        comp = subprocess.run(
            ["cmd.exe", "/c", str(build_bat)], cwd=str(tmp_path), capture_output=True, text=True
        )
        assert comp.returncode == 0, f"MSVC cl failed:\n{comp.stdout}\n{comp.stderr}"
        return subprocess.run([str(exe_path)], capture_output=True, text=True, check=True)

    pytest.fail("No C++20 compiler (g++ >= 10, clang++, or MSVC) available")


def _cpp_byte_array(name: str, data: bytes) -> str:
    items = ", ".join(f"0x{b:02x}u" for b in data)
    return f"static constexpr std::array<std::uint8_t, {len(data)}> {name} = {{{items}}};"


def test_cpp20_multi_header_odr_and_execution(tmp_path: Path) -> None:
    captures = make_demo_captures(tmp_path / "samples")
    g_spec = game_net_spec()
    i_spec = iot_sensor_spec()

    (tmp_path / "game_net.hpp").write_text(generate_cpp_dissector(g_spec), encoding="utf-8")
    (tmp_path / "iot_sensor.hpp").write_text(generate_cpp_dissector(i_spec), encoding="utf-8")

    # Extract real reassembled packets from game_net.pcapng & iot_sensor.pcap
    g_flows = read_flows(tmp_path / "samples" / "game_net.pcapng")
    i_flows = read_flows(tmp_path / "samples" / "iot_sensor.pcap")

    # First frame in c2s_stream is client_hello; first frame in s2c_stream is server_welcome
    c2s = g_flows[0].c2s_stream
    f1_len = struct.unpack_from("<H", c2s, 2)[0] + 11
    f_hello = c2s[:f1_len]
    f_pos = c2s[f1_len : f1_len + struct.unpack_from("<H", c2s, f1_len + 2)[0] + 11]

    s2c = g_flows[0].s2c_stream
    f2_len = struct.unpack_from("<H", s2c, 2)[0] + 11
    f_welcome = s2c[:f2_len]

    bad_crc = bytearray(f_hello)
    bad_crc[-1] ^= 0xFF

    iot_reg = i_flows[0].turns[0].data
    iot_tele = i_flows[0].turns[2].data

    cpp_src = f"""
#include "game_net.hpp"
#include "iot_sensor.hpp"
#include <cassert>
#include <cmath>
#include <iostream>

int main() {{
    using namespace wirespec_gen;
    {_cpp_byte_array("hello_bytes", f_hello)}
    {_cpp_byte_array("welcome_bytes", f_welcome)}
    {_cpp_byte_array("pos_bytes", f_pos)}
    {_cpp_byte_array("bad_crc_bytes", bytes(bad_crc))}
    {_cpp_byte_array("iot_reg_bytes", iot_reg)}
    {_cpp_byte_array("iot_tele_bytes", iot_tele)}

    auto sz1 = game_net_proto::peek_frame_size(std::span<const std::uint8_t>(hello_bytes).subspan(0, 4));
    assert(sz1.has_value() && *sz1 == hello_bytes.size());

    auto pkt1 = game_net_proto::dissect_frame(hello_bytes);
    assert(pkt1.has_value());
    assert(pkt1->opcode == game_net_proto::Opcode::ClientHello);
    const auto& v1 = std::get<game_net_proto::ClientHelloView>(pkt1->payload);
    assert(v1.protocol_ver == 42u);
    assert(v1.player_name == "lunizura");

    auto pkt2 = game_net_proto::dissect_frame(welcome_bytes);
    assert(pkt2.has_value());
    const auto& v2 = std::get<game_net_proto::ServerWelcomeView>(pkt2->payload);
    assert(v2.session_id == 0xCAFEBABEu);
    assert(std::fabs(v2.tick_rate - 60.0f) < 1e-4f);

    auto pkt3 = game_net_proto::dissect_frame(pos_bytes);
    assert(pkt3.has_value());
    const auto& v3 = std::get<game_net_proto::PosSyncView>(pkt3->payload);
    assert(std::fabs(v3.x - 12.5f) < 1e-4f);
    assert(std::fabs(v3.z - (-3.25f)) < 1e-4f);

    // Corrupted CRC32 and truncated frames must return std::nullopt
    assert(!game_net_proto::dissect_frame(bad_crc_bytes).has_value());
    assert(!game_net_proto::dissect_frame(std::span<const std::uint8_t>(hello_bytes).subspan(0, 8)).has_value());

    // Second header in same translation unit (BE UDP)
    auto ipkt1 = iot_sensor_proto::dissect_frame(iot_reg_bytes);
    assert(ipkt1.has_value());
    const auto& iv1 = std::get<iot_sensor_proto::SensorRegView>(ipkt1->payload);
    assert(iv1.device_id == 0x10203040u);
    assert(iv1.fw_ver == 204u);

    auto ipkt2 = iot_sensor_proto::dissect_frame(iot_tele_bytes);
    assert(ipkt2.has_value());
    const auto& iv2 = std::get<iot_sensor_proto::TelemetryView>(ipkt2->payload);
    assert(std::fabs(iv2.temp_c - 24.5f) < 1e-4f);
    assert(iv2.humidity == 580u);

    std::cout << "CPP20_ODR_OK\\n";
    return 0;
}}
"""
    assert captures["game_net.pcapng"]
    run_res = _compile_and_run_cpp20(tmp_path, cpp_src)
    assert "CPP20_ODR_OK" in run_res.stdout


def test_generated_python_codec_exec(tmp_path: Path) -> None:
    make_demo_captures(tmp_path)
    g_flows = read_flows(tmp_path / "game_net.pcapng")

    ns: dict[str, object] = {}
    exec(generate_python_codec(game_net_spec()), ns)
    framer = ns["StreamFramer"]()  # type: ignore[operator]

    # 1-byte drip feed across full c2s stream
    packets = []
    for byte_idx in range(len(g_flows[0].c2s_stream)):
        packets.extend(framer.feed(g_flows[0].c2s_stream[byte_idx : byte_idx + 1]))  # type: ignore[attr-defined]
    assert framer.pending_bytes == 0  # type: ignore[attr-defined]
    assert len(packets) == 4
    assert packets[0].body.player_name == "lunizura"
    assert packets[0].body.protocol_ver == 42

    # Corrupted CRC raises ValueError
    bad_frame = bytearray(_encode_game_net_frame(0x04, 1, struct.pack("<I", 99)))
    bad_frame[-1] ^= 0x01
    with pytest.raises(ValueError):
        ns["dissect_frame"](bytes(bad_frame))  # type: ignore[operator]

    # UDP BE Python codec
    iot_flows = read_flows(tmp_path / "iot_sensor.pcap")
    iot_ns: dict[str, object] = {}
    exec(generate_python_codec(iot_sensor_spec()), iot_ns)
    iot_framer = iot_ns["StreamFramer"]()  # type: ignore[operator]
    udp_pkts = iot_framer.feed(iot_flows[0].turns[2].data)  # type: ignore[attr-defined]
    assert len(udp_pkts) == 1
    assert abs(udp_pkts[0].body.temp_c - 24.5) < 1e-5
    assert udp_pkts[0].body.humidity == 580


def test_html_report_strict_xss_escaping() -> None:
    spec = WireSpec(
        id="xss_proto",
        title='<script>alert("title")</script>',
        transport="udp",
        default_port=9999,
        endian=Endian.LE,
        framing="datagram",
        header_fields=[
            FieldSpec(id="opcode", kind=ScalarKind.U8, enum_name="opcode", role="opcode"),
        ],
        enums={"opcode": {0x01: "chat_msg"}},
        messages=[
            MessageSpec(
                opcode=0x01,
                name="chat_msg",
                fields=[FieldSpec(id="text", kind=ScalarKind.STR, size="eos")],
            )
        ],
    )
    from wirespec.pcap_reader import FlowSession, FlowTurn

    xss_payload = b"\x01<script>alert(1)</script><img src=x onerror=alert(2)>"
    flow = FlowSession(
        transport="udp",
        client_endpoint=("127.0.0.1", 50000),
        server_endpoint=("127.0.0.1", 9999),
        c2s_stream=xss_payload,
        s2c_stream=b"",
        turns=[FlowTurn(direction="c2s", ts_us=100, data=xss_payload)],
    )
    html_out = generate_html_report(spec, [flow])
    assert "<script>alert" not in html_out
    assert "<img src=x" not in html_out
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in html_out
    assert "<svg " in html_out


def test_cli_all_subcommands_and_missing_files(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    samples = tmp_path / "samples"
    make_demo_captures(samples)
    pcapng = samples / "game_net.pcapng"
    ksy = samples / "game_net.ksy"

    # 1. pcap-info
    assert cli_main(["pcap-info", str(pcapng)]) == 0
    info_out = json.loads(capsys.readouterr().out)
    assert info_out["flows"][0]["transport"] == "tcp"

    # 2. infer -> .json
    spec_json = tmp_path / "inferred.json"
    assert cli_main(["infer", str(pcapng), "--id", "game_net", "-o", str(spec_json)]) == 0
    assert spec_json.exists()
    capsys.readouterr()

    # 3. verify on both .json and .ksy
    assert cli_main(["verify", str(spec_json), "--pcap", str(pcapng)]) == 0
    ver_out = json.loads(capsys.readouterr().out)
    assert ver_out["passed"] is True
    assert ver_out["score"] >= 90.0

    assert cli_main(["verify", str(ksy), "--pcap", str(pcapng)]) == 0
    capsys.readouterr()

    # 4. compile directly from .ksy -> wireshark-lua, cpp, python, ksy
    lua_out = tmp_path / "game_net.lua"
    assert cli_main(["compile", str(ksy), "--lang", "wireshark-lua", "-o", str(lua_out)]) == 0
    lua_text = lua_out.read_text(encoding="utf-8")
    assert "dissect_tcp_pdus(" in lua_text
    assert "subtree:add_le(" in lua_text

    cpp_out = tmp_path / "game_net.hpp"
    assert cli_main(["compile", str(ksy), "--lang", "cpp", "-o", str(cpp_out)]) == 0
    assert "#ifndef WIRESPEC_GEN_RUNTIME_HELPERS" in cpp_out.read_text(encoding="utf-8")

    py_out = tmp_path / "game_net_codec.py"
    assert cli_main(["compile", str(spec_json), "--lang", "python", "-o", str(py_out)]) == 0
    assert "class StreamFramer:" in py_out.read_text(encoding="utf-8")

    ksy_out = tmp_path / "reemitted.ksy"
    assert cli_main(["compile", str(spec_json), "--lang", "ksy", "-o", str(ksy_out)]) == 0
    assert "switch-on:" in ksy_out.read_text(encoding="utf-8")

    # 5. inspect -> HTML5 report
    html_out = tmp_path / "report.html"
    assert cli_main(["inspect", str(pcapng), "--spec", str(ksy), "-o", str(html_out)]) == 0
    assert "Wireshark Byte-Tree" in html_out.read_text(encoding="utf-8")
    capsys.readouterr()

    # 6. Missing files must exit 1 with clean error message (no uncaught traceback)
    missing = tmp_path / "does_not_exist.pcapng"
    for argv in (
        ["pcap-info", str(missing)],
        ["infer", str(missing)],
        ["verify", str(missing)],
        ["compile", str(missing), "--lang", "wireshark-lua"],
        ["inspect", str(missing)],
    ):
        rc = cli_main(argv)
        captured = capsys.readouterr()
        assert rc == 1
        assert "error:" in captured.err
        assert "Traceback" not in captured.err


def test_samples_directory_committed_files_exist() -> None:
    repo_root = Path(__file__).resolve().parent.parent
    samples_dir = repo_root / "examples" / "samples"
    for fname in ("game_net.pcapng", "iot_sensor.pcap", "game_net.ksy"):
        p = samples_dir / fname
        assert p.exists(), f"Missing committed demo sample {p}"
        assert p.stat().st_size > 0


def test_cpp20_u1_length_neg_bias_scalar_contents_and_non_crc_trailer(tmp_path: Path) -> None:
    from wirespec.codegen_lua import generate_wireshark_lua
    from wirespec.errors import KsySchemaError
    from wirespec.pcap_reader import FlowSession, FlowTurn

    edge_spec = WireSpec(
        id="edge_proto",
        transport="tcp",
        default_port=9100,
        endian=Endian.LE,
        framing="length_prefix",
        header_fields=[
            FieldSpec(
                id="magic",
                kind=ScalarKind.U16,
                endian=Endian.BE,
                contents=[0x57, 0x50],
                role="magic",
            ),
            FieldSpec(id="raw_len", kind=ScalarKind.U8, role="length", length_bias=-2),
            FieldSpec(id="opcode", kind=ScalarKind.U8, role="opcode"),
            FieldSpec(id="slen", kind=ScalarKind.U8),
        ],
        trailer_fields=[
            FieldSpec(id="tag", kind=ScalarKind.BYTES, size=2),
            FieldSpec(id="tail_f", kind=ScalarKind.F32),
        ],
        messages=[
            MessageSpec(
                opcode=1,
                name="ping",
                fields=[FieldSpec(id="txt", kind=ScalarKind.STR, size="slen")],
            )
        ],
    )

    (tmp_path / "edge_proto.hpp").write_text(generate_cpp_dissector(edge_spec), encoding="utf-8")

    # Frame: magic(2) + raw_len(u8) + opcode(1) + slen(1) + txt("hi") + tag(2) + tail_f(4)
    # total = 13 -> raw_len = 13 - (-2) = 15
    good_frame = (
        b"\x57\x50" + struct.pack("<BBB", 15, 1, 2) + b"hi" + b"\xaa\xbb" + struct.pack("<f", 3.5)
    )
    bad_magic = b"\x57\x51" + good_frame[2:]
    empty_txt_frame = (
        b"\x57\x50" + struct.pack("<BBB", 13, 1, 0) + b"\xaa\xbb" + struct.pack("<f", 1.25)
    )

    cpp_src = f"""
#include "edge_proto.hpp"
#include <cassert>
#include <cmath>
#include <iostream>

int main() {{
    using namespace wirespec_gen;
    {_cpp_byte_array("good_bytes", good_frame)}
    {_cpp_byte_array("bad_magic_bytes", bad_magic)}
    {_cpp_byte_array("empty_txt_bytes", empty_txt_frame)}

    auto sz = edge_proto_proto::peek_frame_size(std::span<const std::uint8_t>(good_bytes).subspan(0, 3));
    assert(sz.has_value() && *sz == good_bytes.size());

    auto pkt = edge_proto_proto::dissect_frame(good_bytes);
    assert(pkt.has_value());
    const auto& v = std::get<edge_proto_proto::PingView>(pkt->payload);
    assert(v.txt == "hi");
    assert(pkt->trailer.tag.size() == 2 && pkt->trailer.tag[0] == 0xAAu);
    assert(std::fabs(pkt->trailer.tail_f - 3.5f) < 1e-4f);

    // Mismatched scalar contents must fail
    assert(!edge_proto_proto::dissect_frame(bad_magic_bytes).has_value());

    // Zero-length runtime string must still succeed
    auto pkt2 = edge_proto_proto::dissect_frame(empty_txt_bytes);
    assert(pkt2.has_value());
    assert(std::get<edge_proto_proto::PingView>(pkt2->payload).txt.empty());

    std::cout << "EDGE_CPP_OK\\n";
    return 0;
}}
"""
    res = _compile_and_run_cpp20(tmp_path, cpp_src)
    assert "EDGE_CPP_OK" in res.stdout

    # HTML report handles u1 length field without failing
    flow = FlowSession(
        transport="tcp",
        client_endpoint=("1.1.1.1", 1111),
        server_endpoint=("2.2.2.2", 9100),
        c2s_stream=good_frame,
        s2c_stream=b"",
        turns=[FlowTurn("c2s", 100, good_frame)],
    )
    html_doc = generate_html_report(edge_spec, [flow])
    assert "Frames: 1" in html_doc

    # Lua guards zero-length variable field
    lua_doc = generate_wireshark_lua(edge_spec)
    assert "if val_slen > 0 then" in lua_doc

    # Unknown size reference raises KsySchemaError cleanly
    bad_ref = WireSpec(
        id="bad_ref",
        header_fields=[FieldSpec(id="op", kind=ScalarKind.U8, role="opcode")],
        messages=[
            MessageSpec(
                opcode=1,
                name="m",
                fields=[FieldSpec(id="x", kind=ScalarKind.STR, size="missing_len")],
            )
        ],
    )
    with pytest.raises(KsySchemaError):
        generate_cpp_dissector(bad_ref)


def test_cli_rejects_binary_file_as_spec(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    samples = tmp_path / "samples"
    make_demo_captures(samples)
    pcapng = samples / "game_net.pcapng"

    rc = cli_main(["compile", str(pcapng), "--lang", "cpp"])
    err = capsys.readouterr().err
    assert rc == 1
    assert "error:" in err
    assert "Traceback" not in err


def test_codegen_title_sanitization_and_lua_guards(tmp_path: Path) -> None:
    from wirespec.codegen_lua import generate_wireshark_lua

    evil_title = 'Demo\r\nos.execute("pwn")\n#error PWNED\n"""\nimport os\\'
    spec = WireSpec(
        id="safe_proto",
        title=evil_title,
        transport="tcp",
        default_port=9300,
        endian=Endian.LE,
        framing="length_prefix",
        header_fields=[
            FieldSpec(id="plen", kind=ScalarKind.U16, role="length", length_bias=-2),
            FieldSpec(id="op", kind=ScalarKind.U8, role="opcode"),
            FieldSpec(id="signed_len", kind=ScalarKind.I8),
        ],
        messages=[
            MessageSpec(
                opcode=1,
                name="msg",
                fields=[FieldSpec(id="txt", kind=ScalarKind.STR, size="signed_len")],
            )
        ],
    )

    # 1. Lua: comment is single-line, \r and \n escaped in strings, negative size & pdu_len guarded
    lua = generate_wireshark_lua(spec)
    first_line = lua.splitlines()[0]
    assert first_line.startswith("-- Generated by wirespec for ")
    assert not any(line.strip().startswith('os.execute("pwn")') for line in lua.splitlines())
    assert "\\r\\n" in lua
    assert "if val_signed_len < 0 or off + val_signed_len > payload_end then return off end" in lua
    assert "local pdu_len = raw_len - 2" in lua
    assert "if pdu_len < 4 then return 0 end" in lua

    # 2. Python: compiles & exec()s cleanly with zero SyntaxError
    py_src = generate_python_codec(spec)
    ns: dict[str, object] = {}
    exec(compile(py_src, "<safe_proto>", "exec"), ns)
    assert "Zero-dependency Python 3.10+ codec for " in str(ns["__doc__"])

    # 3. C++20: comment is single-line (no raw #error PWNED, no trailing \) and compiles cleanly with /WX / -Werror
    cpp_hdr = generate_cpp_dissector(spec)
    cpp_comment_line = cpp_hdr.splitlines()[1]
    assert cpp_comment_line.startswith("// Generated by wirespec for ")
    assert not cpp_comment_line.rstrip().endswith("\\")
    assert not any(line.strip().startswith("#error") for line in cpp_hdr.splitlines())
    (tmp_path / "safe_proto.hpp").write_text(cpp_hdr, encoding="utf-8")
    runner = """
#include "safe_proto.hpp"
#include <cassert>
#include <iostream>
int main() {
    using namespace wirespec_gen;
    // Negative signed_len (-1 = 0xFF) must return std::nullopt
    static constexpr std::array<std::uint8_t, 4> neg_sz = {0x06u, 0x00u, 0x01u, 0xffu};
    assert(!safe_proto_proto::dissect_frame(neg_sz).has_value());
    // Underflow raw_len = 1 (< neg_bias = 2) must return std::nullopt
    static constexpr std::array<std::uint8_t, 4> underflow = {0x01u, 0x00u, 0x01u, 0x00u};
    assert(!safe_proto_proto::peek_frame_size(underflow).has_value());
    // Computed total < kMinHeaderSize (raw_len = 4 -> total = 2 < 4) must return std::nullopt
    static constexpr std::array<std::uint8_t, 4> too_small = {0x04u, 0x00u, 0x01u, 0x00u};
    assert(!safe_proto_proto::peek_frame_size(too_small).has_value());
    std::cout << "SAFE_CPP_OK\\n";
    return 0;
}
"""
    res = _compile_and_run_cpp20(tmp_path, runner)
    assert "SAFE_CPP_OK" in res.stdout


def test_cpp20_oob_contents_wraparound_shadowing_and_missing_opcode(tmp_path: Path) -> None:
    from wirespec.codegen_lua import generate_wireshark_lua
    from wirespec.errors import WireSpecError
    from wirespec.oracle import dissect_frame_py
    from wirespec.pcap_reader import FlowSession, FlowTurn

    # A. UDP contents-only BYTES (size=None): empty buffer must NOT read OOB
    udp_magic_spec = WireSpec(
        id="udp_magic",
        transport="udp",
        default_port=9301,
        endian=Endian.LE,
        framing="datagram",
        header_fields=[
            FieldSpec(id="magic", kind=ScalarKind.BYTES, contents=[0xAA, 0x55], role="magic"),
        ],
    )
    (tmp_path / "udp_magic.hpp").write_text(
        generate_cpp_dissector(udp_magic_spec), encoding="utf-8"
    )

    # B. TCP U64 length with positive bias=16: 0xFFFFFFFFFFFFFFFF must NOT wrap around to 15!
    u64_wrap_spec = WireSpec(
        id="u64_wrap",
        transport="tcp",
        default_port=9302,
        endian=Endian.LE,
        framing="length_prefix",
        header_fields=[
            FieldSpec(id="magic", kind=ScalarKind.BYTES, contents=[0x57, 0x50], role="magic"),
            FieldSpec(id="plen", kind=ScalarKind.U64, role="length", length_bias=16),
            FieldSpec(id="op", kind=ScalarKind.U8, role="opcode"),
        ],
        messages=[
            MessageSpec(
                opcode=1, name="ping", fields=[FieldSpec(id="pad", kind=ScalarKind.BYTES, size=5)]
            )
        ],
    )
    (tmp_path / "u64_wrap.hpp").write_text(generate_cpp_dissector(u64_wrap_spec), encoding="utf-8")

    # C. Header/body field name shadowing: body 'len' shadows header 'len' after declaration
    shadow_spec = WireSpec(
        id="shadow_proto",
        transport="tcp",
        default_port=9303,
        endian=Endian.LE,
        framing="length_prefix",
        header_fields=[
            FieldSpec(id="len", kind=ScalarKind.U16, role="length", length_bias=3),
            FieldSpec(id="op", kind=ScalarKind.U8, role="opcode"),
        ],
        messages=[
            MessageSpec(
                opcode=1,
                name="chat",
                fields=[
                    FieldSpec(id="len", kind=ScalarKind.U8),
                    FieldSpec(id="msg", kind=ScalarKind.STR, size="len"),
                ],
            )
        ],
    )
    (tmp_path / "shadow_proto.hpp").write_text(
        generate_cpp_dissector(shadow_spec), encoding="utf-8"
    )
    shadow_frame = struct.pack("<HBB", 6, 1, 5) + b"hello"

    # D. Missing opcode role with opcode=0 message must be rejected consistently across all 4 backends
    no_op_spec = WireSpec(
        id="no_op_proto",
        transport="udp",
        default_port=9304,
        endian=Endian.LE,
        framing="datagram",
        header_fields=[FieldSpec(id="tag", kind=ScalarKind.U8)],
        messages=[
            MessageSpec(opcode=0, name="zero_msg", fields=[FieldSpec(id="v", kind=ScalarKind.U8)])
        ],
    )
    (tmp_path / "no_op_proto.hpp").write_text(generate_cpp_dissector(no_op_spec), encoding="utf-8")

    # Verify Python codec, Oracle, Lua, HTML agreement on C, B, and D
    assert dissect_frame_py(shadow_spec, shadow_frame)["values"]["msg"] == "hello"
    py_shadow_ns: dict[str, object] = {}
    exec(generate_python_codec(shadow_spec), py_shadow_ns)
    py_shadow_pkt = py_shadow_ns["dissect_frame"](shadow_frame)  # type: ignore[operator]
    assert py_shadow_pkt.body.msg == "hello"

    # HTML report handles contents-only BYTES (size=None) before TCP length field
    valid_u64_frame = b"WP" + struct.pack("<QB", 0, 1) + b"12345"
    u64_flow = FlowSession(
        transport="tcp",
        client_endpoint=("1.1.1.1", 1000),
        server_endpoint=("2.2.2.2", 9302),
        c2s_stream=valid_u64_frame,
        s2c_stream=b"",
        turns=[FlowTurn("c2s", 100, valid_u64_frame)],
    )
    assert "Frames: 1" in generate_html_report(u64_wrap_spec, [u64_flow])

    # Missing opcode-role alignment across Oracle, Python, Lua (and C++ below)
    with pytest.raises(WireSpecError):
        dissect_frame_py(no_op_spec, b"\x00\x42")
    py_noop_ns: dict[str, object] = {}
    exec(generate_python_codec(no_op_spec), py_noop_ns)
    with pytest.raises(ValueError):
        py_noop_ns["dissect_frame"](b"\x00\x42")  # type: ignore[operator]
    assert "opcode_val == 0x00" not in generate_wireshark_lua(no_op_spec)

    wrap_attack_bytes = b"WP" + struct.pack("<QB", 0xFFFFFFFFFFFFFFFF, 1) + b"\x00\x00\x00\x00"
    cpp_runner = f"""
#include "udp_magic.hpp"
#include "u64_wrap.hpp"
#include "shadow_proto.hpp"
#include "no_op_proto.hpp"
#include <cassert>
#include <iostream>

int main() {{
    using namespace wirespec_gen;
    // A. Empty UDP buffer & 1-byte buffer must return std::nullopt without OOB read
    static_assert(udp_magic_proto::kMinHeaderSize == 2u);
    std::span<const std::uint8_t> empty_buf{{}};
    assert(!udp_magic_proto::peek_frame_size(empty_buf).has_value());
    assert(!udp_magic_proto::dissect_frame(empty_buf).has_value());
    static constexpr std::array<std::uint8_t, 1> short_magic = {{0xaau}};
    assert(!udp_magic_proto::peek_frame_size(short_magic).has_value());
    static constexpr std::array<std::uint8_t, 2> good_magic = {{0xaau, 0x55u}};
    assert(udp_magic_proto::dissect_frame(good_magic).has_value());

    // B. U64 wraparound (0xFFFFFFFFFFFFFFFF + 16) must return std::nullopt; valid frame succeeds
    {_cpp_byte_array("wrap_attack", wrap_attack_bytes)}
    {_cpp_byte_array("valid_u64", valid_u64_frame)}
    assert(!u64_wrap_proto::peek_frame_size(wrap_attack).has_value());
    assert(!u64_wrap_proto::dissect_frame(wrap_attack).has_value());
    auto ok_u64 = u64_wrap_proto::dissect_frame(valid_u64);
    assert(ok_u64.has_value());

    // C. Body shadowing header 'len'
    {_cpp_byte_array("shadow_bytes", shadow_frame)}
    auto spkt = shadow_proto_proto::dissect_frame(shadow_bytes);
    assert(spkt.has_value());
    assert(std::get<shadow_proto_proto::ChatView>(spkt->payload).msg == "hello");

    // D. Missing opcode role must NOT dispatch opcode 0
    static constexpr std::array<std::uint8_t, 2> noop_bytes = {{0x00u, 0x42u}};
    assert(!no_op_proto_proto::dissect_frame(noop_bytes).has_value());

    std::cout << "AUDIT_CPP20_OK\\n";
    return 0;
}}
"""
    res = _compile_and_run_cpp20(tmp_path, cpp_runner)
    assert "AUDIT_CPP20_OK" in res.stdout


def test_cli_inspect_default_port_fallback_and_clean_errors(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    from wirespec.synthetic_pcaps import build_ethernet_ipv4_udp, write_classic_pcap

    # 1. _cmd_inspect with --spec and no --port falls back to spec.default_port
    # Send server-first packet so without port_hint server would be mislabeled as client!
    spec = iot_sensor_spec()
    ksy_path = tmp_path / "iot.ksy"
    from wirespec.ksy_parser import dump_ksy

    ksy_path.write_text(dump_ksy(spec), encoding="utf-8")
    s2c_pkt = struct.pack(">2sBHBI", b"\xaa\x55", 0x11, 1, 0, 5000)
    c2s_pkt = struct.pack(">2sBHIH", b"\xaa\x55", 0x10, 1, 0x10203040, 204)
    pcap_path = tmp_path / "server_first.pcap"
    pcap_path.write_bytes(
        write_classic_pcap(
            [
                (1000, build_ethernet_ipv4_udp("10.0.0.1", 5683, "10.0.0.2", 49152, s2c_pkt)),
                (2000, build_ethernet_ipv4_udp("10.0.0.2", 49152, "10.0.0.1", 5683, c2s_pkt)),
            ]
        )
    )
    html_out = tmp_path / "inspect.html"
    rc = cli_main(["inspect", str(pcap_path), "--spec", str(ksy_path), "-o", str(html_out)])
    capsys.readouterr()
    assert rc == 0
    html_text = html_out.read_text(encoding="utf-8")
    # First packet came from port 5683 (server) -> must be labeled S2C, not C2S
    first_card_idx = html_text.index('data-dir="')
    assert html_text[first_card_idx : first_card_idx + 14] == 'data-dir="s2c"'

    # 2. Malformed .ksy & bad length_bias exit 1 cleanly without raw tracebacks
    bad_ksy = tmp_path / "bad.ksy"
    bad_ksy.write_text(
        "meta:\n  id: bad\n  ks-port: not_a_port\nseq:\n  - id: op\n    type: u1\n",
        encoding="utf-8",
    )
    rc_bad = cli_main(["compile", str(bad_ksy), "--lang", "cpp"])
    err_bad = capsys.readouterr().err
    assert rc_bad == 1
    assert "error:" in err_bad
    assert "Traceback" not in err_bad

    bad_bias_ksy = tmp_path / "bad_bias.ksy"
    bad_bias_ksy.write_text(
        "meta:\n  id: bb\n  ks-transport: tcp\n  ks-framing: length_prefix\n"
        "seq:\n  - id: plen\n    type: u2\n    ks-role: length\n    ks-length-bias: 100\n"
        "  - id: op\n    type: u1\n    ks-role: opcode\n"
        "  - id: body\n    type:\n      switch-on: op\n      cases:\n        1: m\n"
        "types:\n  m:\n    seq:\n      - id: x\n        type: u1\n",
        encoding="utf-8",
    )
    rc_ver = cli_main(["verify", str(bad_bias_ksy)])
    out_ver = capsys.readouterr()
    assert rc_ver == 1
    assert "Traceback" not in out_ver.err
    ver_json = json.loads(out_ver.out)
    assert ver_json["passed"] is False
