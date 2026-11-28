from __future__ import annotations

import math
import random
import re
import struct
import zlib
from dataclasses import dataclass, field
from typing import Any, Sequence

from wirespec.codegen_lua import generate_wireshark_lua
from wirespec.errors import WireSpecError
from wirespec.models import (
    INTEGER_KINDS,
    SCALAR_BYTE_SIZE,
    UNSIGNED_INT_KINDS,
    Endian,
    FieldSpec,
    MessageSpec,
    ScalarKind,
    WireSpec,
    validate_spec,
)
from wirespec.pcap_reader import FlowSession

_STRUCT_CODE: dict[ScalarKind, str] = {
    ScalarKind.U8: "B",
    ScalarKind.U16: "H",
    ScalarKind.U32: "I",
    ScalarKind.U64: "Q",
    ScalarKind.I8: "b",
    ScalarKind.I16: "h",
    ScalarKind.I32: "i",
    ScalarKind.F32: "f",
    ScalarKind.F64: "d",
}


@dataclass
class OracleResult:
    score: float
    passed: bool
    coverage_rate: float
    lua_integrity_rate: float
    reassembly_pass_rate: float
    gate1_passed: bool
    gate2_passed: bool
    gate3_passed: bool
    frames_checked: int
    failures: list[str] = field(default_factory=list)


def _unpack_scalar(kind: ScalarKind, endian: Endian, buf: bytes, off: int) -> tuple[Any, int]:
    sz = SCALAR_BYTE_SIZE[kind]
    if off + sz > len(buf):
        raise WireSpecError(f"Truncated {kind.value} at offset {off} (len={len(buf)})")
    prefix = "<" if endian == Endian.LE else ">"
    val = struct.unpack_from(prefix + _STRUCT_CODE[kind], buf, off)[0]
    return val, off + sz


def _pack_scalar(kind: ScalarKind, endian: Endian, value: Any) -> bytes:
    prefix = "<" if endian == Endian.LE else ">"
    try:
        return struct.pack(prefix + _STRUCT_CODE[kind], value)
    except struct.error as exc:
        raise WireSpecError(f"Cannot pack {kind.value} value {value!r}: {exc}") from exc


def _results_equal(a: Any, b: Any) -> bool:
    if isinstance(a, float) and isinstance(b, float):
        return (math.isnan(a) and math.isnan(b)) or a == b
    if type(a) is not type(b):
        return bool(a == b)
    if isinstance(a, dict):
        return a.keys() == b.keys() and all(_results_equal(a[k], b[k]) for k in a)
    if isinstance(a, (list, tuple)):
        return len(a) == len(b) and all(_results_equal(x, y) for x, y in zip(a, b))
    return bool(a == b)


def _clamp_seq_for_kind(kind: ScalarKind, seq_num: int) -> int | float:
    if kind == ScalarKind.I8:
        return seq_num & 0x7F
    if kind == ScalarKind.U8:
        return seq_num & 0xFF
    if kind == ScalarKind.I16:
        return seq_num & 0x7FFF
    if kind == ScalarKind.U16:
        return seq_num & 0xFFFF
    if kind == ScalarKind.I32:
        return seq_num & 0x7FFFFFFF
    if kind in (ScalarKind.F32, ScalarKind.F64):
        return float(seq_num)
    return seq_num


def _read_field(
    f: FieldSpec,
    spec_endian: Endian,
    buf: bytes,
    off: int,
    bound: int,
    env: dict[str, Any],
) -> tuple[Any, int, int]:
    eff_endian = f.endian or spec_endian
    if f.kind in SCALAR_BYTE_SIZE:
        sz = SCALAR_BYTE_SIZE[f.kind]
        if off + sz > bound:
            raise WireSpecError(f"Field {f.id!r} exceeds bound {bound} at offset {off}")
        val, new_off = _unpack_scalar(f.kind, eff_endian, buf, off)
        if f.contents is not None:
            raw = list(buf[off:new_off])
            if raw != f.contents:
                raise WireSpecError(f"Magic mismatch on {f.id!r}: {raw} != {f.contents}")
        return val, sz, new_off

    if f.kind == ScalarKind.STRZ:
        nul_idx = buf.find(b"\x00", off, bound)
        if nul_idx == -1:
            raise WireSpecError(f"Unterminated strz field {f.id!r} at offset {off}")
        raw_str = buf[off:nul_idx].decode("utf-8", errors="replace")
        sz = (nul_idx - off) + 1
        return raw_str, sz, off + sz

    # STR or BYTES
    fixed_sz = f.fixed_byte_size()
    if f.size == "eos":
        sz = bound - off
    elif fixed_sz is not None:
        sz = fixed_sz
    elif isinstance(f.size, str):
        if f.size not in env:
            raise WireSpecError(f"Referenced length field {f.size!r} missing for {f.id!r}")
        sz = int(env[f.size])
    else:
        sz = bound - off

    if sz < 0 or off + sz > bound:
        raise WireSpecError(f"Field {f.id!r} size {sz} exceeds bound {bound} at offset {off}")

    raw_bytes = buf[off : off + sz]
    if f.contents is not None and list(raw_bytes) != f.contents:
        raise WireSpecError(f"Magic mismatch on {f.id!r}: {list(raw_bytes)} != {f.contents}")

    val: Any = (
        raw_bytes.decode("utf-8", errors="replace") if f.kind == ScalarKind.STR else raw_bytes
    )
    return val, sz, off + sz


def _trailer_byte_size(spec: WireSpec) -> int:
    total = 0
    for tf in spec.trailer_fields:
        fsz = tf.fixed_byte_size()
        if fsz is None:
            raise WireSpecError(f"Trailer field {tf.id!r} must have fixed size")
        total += fsz
    return total


def _length_field_info(spec: WireSpec) -> tuple[FieldSpec, int, int, Endian]:
    off = 0
    for hf in spec.header_fields:
        if hf.role == "length":
            if hf.kind not in UNSIGNED_INT_KINDS:
                raise WireSpecError(f"Length field {hf.id!r} must be an unsigned integer")
            return hf, off, SCALAR_BYTE_SIZE[hf.kind], (hf.endian or spec.endian)
        fsz = hf.fixed_byte_size()
        if fsz is None:
            raise WireSpecError("Variable-sized field before length field is unsupported")
        off += fsz
    raise WireSpecError("No length field found in TCP length_prefix spec")


def dissect_frame_py(spec: WireSpec, frame: bytes) -> dict[str, Any]:
    validate_spec(spec)
    trailer_sz = _trailer_byte_size(spec)
    if len(frame) < trailer_sz:
        raise WireSpecError(f"Frame length {len(frame)} shorter than trailer {trailer_sz}")

    body_end = len(frame) - trailer_sz
    off = 0
    env: dict[str, Any] = {}
    fields: list[tuple[str, int, int, Any]] = []
    opcode_val: int | None = None
    expected_len: int | None = None

    for hf in spec.header_fields:
        val, sz, new_off = _read_field(hf, spec.endian, frame, off, body_end, env)
        fields.append((f"header.{hf.id}", off, sz, val))
        env[hf.id] = val
        if hf.role == "opcode":
            opcode_val = int(val)
        elif hf.role == "length":
            expected_len = int(val) + hf.length_bias
        off = new_off

    if expected_len is not None and expected_len != len(frame):
        raise WireSpecError(f"Frame length {len(frame)} does not match expected {expected_len}")

    msg_by_op = {m.opcode: m for m in spec.messages}
    matched_msg: MessageSpec | None = None
    if opcode_val is not None and opcode_val in msg_by_op:
        matched_msg = msg_by_op[opcode_val]
        for mf in matched_msg.fields:
            val, sz, new_off = _read_field(mf, spec.endian, frame, off, body_end, env)
            fields.append((f"{matched_msg.name}.{mf.id}", off, sz, val))
            env[mf.id] = val
            off = new_off
        if off != body_end:
            raise WireSpecError(
                f"Unconsumed body bytes in {matched_msg.name}: off={off}, body_end={body_end}"
            )
    elif spec.messages:
        raise WireSpecError(f"Unknown opcode {opcode_val!r} in frame")

    off = body_end
    for tf in spec.trailer_fields:
        val, sz, new_off = _read_field(tf, spec.endian, frame, off, len(frame), env)
        if tf.role == "crc32":
            computed = zlib.crc32(frame[:off]) & 0xFFFFFFFF
            if int(val) != computed:
                raise WireSpecError(
                    f"CRC32 mismatch: got 0x{int(val):08x}, expected 0x{computed:08x}"
                )
        fields.append((f"trailer.{tf.id}", off, sz, val))
        env[tf.id] = val
        off = new_off

    return {
        "opcode": opcode_val,
        "message": matched_msg.name if matched_msg else None,
        "length": len(frame),
        "fields": fields,
        "values": env,
    }


def reassemble_and_dissect_stream(spec: WireSpec, chunks: Sequence[bytes]) -> list[dict[str, Any]]:
    validate_spec(spec)
    if spec.transport == "udp" or spec.framing == "datagram":
        return [dissect_frame_py(spec, chunk) for chunk in chunks if chunk]

    len_field, len_off, len_sz, len_eff = _length_field_info(spec)
    min_need = len_off + len_sz
    min_frame_len = max(
        min_need,
        sum(hf.fixed_byte_size() or 0 for hf in spec.header_fields) + _trailer_byte_size(spec),
    )
    buf = bytearray()
    out: list[dict[str, Any]] = []

    for chunk in chunks:
        if not chunk:
            continue
        buf.extend(chunk)
        while len(buf) >= min_need:
            raw_len, _ = _unpack_scalar(len_field.kind, len_eff, bytes(buf), len_off)
            pdu_len = int(raw_len) + len_field.length_bias
            if pdu_len < min_frame_len:
                raise WireSpecError(f"Invalid PDU length {pdu_len} < minimum frame {min_frame_len}")
            if len(buf) < pdu_len:
                break
            frame = bytes(buf[:pdu_len])
            del buf[:pdu_len]
            out.append(dissect_frame_py(spec, frame))

    if buf:
        raise WireSpecError(f"Stream ended with {len(buf)} unframed trailing bytes")
    return out


def _synthesize_valid_frame(spec: WireSpec, msg: MessageSpec | None, seq_num: int) -> bytes:
    env: dict[str, Any] = {}
    referenced_by_hdr = {
        hf.size for hf in spec.header_fields if isinstance(hf.size, str) and hf.size != "eos"
    }
    referenced_by_msg = (
        {mf.size for mf in msg.fields if isinstance(mf.size, str) and mf.size != "eos"}
        if msg is not None
        else set()
    )
    referenced_by_trl = {
        tf.size for tf in spec.trailer_fields if isinstance(tf.size, str) and tf.size != "eos"
    }
    hdr_refs = referenced_by_hdr | referenced_by_msg | referenced_by_trl
    for hf in spec.header_fields:
        if hf.id in hdr_refs and hf.kind in INTEGER_KINDS:
            env[hf.id] = 4

    body_buf = bytearray()
    if msg is not None:
        for mf in msg.fields:
            eff = mf.endian or spec.endian
            if mf.contents is not None:
                body_buf.extend(mf.contents)
            elif mf.kind == ScalarKind.STR:
                text = f"msg_{seq_num}".encode("utf-8")
                fixed_sz = mf.fixed_byte_size()
                if fixed_sz is not None:
                    text = text[:fixed_sz].ljust(fixed_sz, b"x")
                elif isinstance(mf.size, str) and mf.size in env:
                    target_len = int(env[mf.size])
                    text = text[:target_len].ljust(target_len, b"x")
                body_buf.extend(text)
            elif mf.kind == ScalarKind.STRZ:
                body_buf.extend(f"z_{seq_num}".encode("utf-8") + b"\x00")
            elif mf.kind == ScalarKind.BYTES:
                fixed_sz = mf.fixed_byte_size()
                if fixed_sz is not None:
                    sz = fixed_sz
                elif isinstance(mf.size, str) and mf.size in env:
                    sz = int(env[mf.size])
                else:
                    sz = 4
                body_buf.extend(bytes((i + seq_num) & 0xFF for i in range(sz)))
            elif mf.kind in (ScalarKind.F32, ScalarKind.F64):
                val = float(seq_num) + 1.5
                env[mf.id] = val
                body_buf.extend(_pack_scalar(mf.kind, eff, val))
            else:
                # Check if a later field references this field as its size
                is_len_ref = any(other.size == mf.id for other in msg.fields)
                val = 4 if is_len_ref else (seq_num & 0x7F)
                env[mf.id] = val
                body_buf.extend(_pack_scalar(mf.kind, eff, val))

    # Build header with placeholder length first
    hdr_parts: list[bytes] = []
    len_idx: int | None = None
    len_field: FieldSpec | None = None
    for idx, hf in enumerate(spec.header_fields):
        eff = hf.endian or spec.endian
        if hf.contents is not None:
            hdr_parts.append(bytes(hf.contents))
        elif hf.role == "length":
            len_idx = idx
            len_field = hf
            hdr_parts.append(b"\x00" * SCALAR_BYTE_SIZE[hf.kind])
        elif hf.role == "opcode":
            op_val = msg.opcode if msg is not None else 0
            hdr_parts.append(_pack_scalar(hf.kind, eff, op_val))
        elif hf.role == "seq":
            hdr_parts.append(_pack_scalar(hf.kind, eff, _clamp_seq_for_kind(hf.kind, seq_num)))
        elif hf.kind in SCALAR_BYTE_SIZE:
            hdr_parts.append(_pack_scalar(hf.kind, eff, env.get(hf.id, 0)))
        elif hf.kind == ScalarKind.STRZ:
            hdr_parts.append(f"h_{seq_num}".encode("utf-8") + b"\x00")
        elif hf.kind == ScalarKind.STR:
            fixed_sz = hf.fixed_byte_size()
            if fixed_sz is not None:
                hdr_parts.append(b"h" * fixed_sz)
            elif isinstance(hf.size, str) and hf.size in env:
                hdr_parts.append(b"h" * int(env[hf.size]))
            else:
                hdr_parts.append(b"hi")
        else:
            fixed_sz = hf.fixed_byte_size()
            if fixed_sz is not None:
                sz = fixed_sz
            elif isinstance(hf.size, str) and hf.size in env:
                sz = int(env[hf.size])
            else:
                sz = 2
            hdr_parts.append(b"\x00" * sz)

    hdr_bytes_len = sum(len(p) for p in hdr_parts)
    trailer_sz = _trailer_byte_size(spec)
    total_len = hdr_bytes_len + len(body_buf) + trailer_sz
    if len_idx is not None and len_field is not None:
        raw_len = total_len - len_field.length_bias
        max_raw = (1 << (SCALAR_BYTE_SIZE[len_field.kind] * 8)) - 1
        if raw_len < 0 or raw_len > max_raw:
            raise WireSpecError(
                f"Cannot encode length field {len_field.id!r}: raw_len={raw_len} "
                f"(total_len={total_len}, length_bias={len_field.length_bias})"
            )
        hdr_parts[len_idx] = _pack_scalar(len_field.kind, len_field.endian or spec.endian, raw_len)

    prefix = b"".join(hdr_parts) + bytes(body_buf)
    trailer_buf = bytearray()
    for tf in spec.trailer_fields:
        eff = tf.endian or spec.endian
        if tf.contents is not None:
            trailer_buf.extend(tf.contents)
        elif tf.role == "crc32":
            crc = zlib.crc32(prefix + bytes(trailer_buf)) & 0xFFFFFFFF
            trailer_buf.extend(_pack_scalar(tf.kind, eff, crc))
        elif tf.kind in SCALAR_BYTE_SIZE:
            trailer_buf.extend(_pack_scalar(tf.kind, eff, 0))
        else:
            sz = tf.fixed_byte_size() or 0
            trailer_buf.extend(b"\x00" * sz)
    return prefix + bytes(trailer_buf)


def _strip_lua_strings_and_comments(lua_code: str) -> str:
    out: list[str] = []
    i = 0
    n = len(lua_code)
    while i < n:
        ch = lua_code[i]
        if ch == "-" and i + 1 < n and lua_code[i + 1] == "-":
            while i < n and lua_code[i] != "\n":
                i += 1
            out.append("\n")
            continue
        if ch in ('"', "'"):
            quote = ch
            i += 1
            while i < n:
                if lua_code[i] == "\\":
                    i += 2
                    continue
                if lua_code[i] == quote:
                    i += 1
                    break
                i += 1
            out.append(" ")
            continue
        out.append(ch)
        i += 1
    return "".join(out)


def _verify_lua_gate2(spec: WireSpec, lua_code: str) -> tuple[float, list[str]]:
    failures: list[str] = []
    checks_total = 0
    checks_passed = 0

    pid = spec.id
    fields_block_m = re.search(rf"p_{re.escape(pid)}\.fields\s*=\s*\{{(.*?)\}}", lua_code, re.S)
    fields_block = fields_block_m.group(1) if fields_block_m else ""

    all_scoped_fields: list[tuple[str, FieldSpec]] = (
        [("header", hf) for hf in spec.header_fields]
        + [(msg.name, mf) for msg in spec.messages for mf in msg.fields]
        + [("trailer", tf) for tf in spec.trailer_fields]
    )

    for scope, f in all_scoped_fields:
        vname = f"f_{scope}_{f.id}"
        checks_total += 1
        has_decl = re.search(rf"\blocal\s+{re.escape(vname)}\s*=\s*ProtoField\.", lua_code)
        has_reg = re.search(rf"\b{re.escape(vname)}\b", fields_block)
        if has_decl is not None and has_reg is not None:
            checks_passed += 1
        else:
            failures.append(f"Lua missing ProtoField declaration/registration for {vname}")

        if f.kind in SCALAR_BYTE_SIZE and SCALAR_BYTE_SIZE[f.kind] > 1:
            eff = f.endian or spec.endian
            checks_total += 1
            expected_call = (
                f"subtree:add_le({vname}," if eff == Endian.LE else f"subtree:add({vname},"
            )
            wrong_call = f"subtree:add({vname}," if eff == Endian.LE else f"subtree:add_le({vname},"
            if expected_call in lua_code and wrong_call not in lua_code:
                checks_passed += 1
            else:
                failures.append(f"Lua endianness mismatch for {vname}: expected {expected_call}")

    # Balanced block keywords
    stripped = _strip_lua_strings_and_comments(lua_code)
    opens = len(re.findall(r"\b(?:function|if|for|while)\b", stripped))
    ends = len(re.findall(r"\bend\b", stripped))
    checks_total += 1
    if opens >= 1 and opens == ends:
        checks_passed += 1
    else:
        failures.append(f"Lua unbalanced blocks: opens={opens}, ends={ends}")

    # DissectorTable registration
    checks_total += 1
    expected_reg = f'DissectorTable.get("{spec.transport}.port"):add({spec.default_port}, p_{pid})'
    if expected_reg in lua_code:
        checks_passed += 1
    else:
        failures.append(f"Lua missing port registration: {expected_reg}")

    # dissect_tcp_pdus requirement
    checks_total += 1
    has_tcp_pdus = "dissect_tcp_pdus(" in lua_code
    want_tcp_pdus = spec.transport == "tcp" and spec.framing == "length_prefix"
    if has_tcp_pdus == want_tcp_pdus:
        checks_passed += 1
    else:
        failures.append(f"Lua dissect_tcp_pdus={has_tcp_pdus}, expected={want_tcp_pdus}")

    rate = checks_passed / checks_total if checks_total else 1.0
    return rate, failures


def _extract_flow_frames(spec: WireSpec, flows: Sequence[FlowSession]) -> list[bytes]:
    frames: list[bytes] = []
    if spec.transport == "udp" or spec.framing == "datagram":
        for flow in flows:
            for turn in flow.turns:
                if turn.data:
                    frames.append(turn.data)
        return frames

    len_field, len_off, len_sz, len_eff = _length_field_info(spec)
    min_need = len_off + len_sz
    for flow in flows:
        for stream in (flow.c2s_stream, flow.s2c_stream):
            pos = 0
            while pos < len(stream):
                if pos + min_need > len(stream):
                    raise WireSpecError("Truncated length header in flow stream")
                raw_len, _ = _unpack_scalar(len_field.kind, len_eff, stream, pos + len_off)
                pdu_len = int(raw_len) + len_field.length_bias
                if pdu_len < min_need or pos + pdu_len > len(stream):
                    raise WireSpecError("Invalid PDU bounds in flow stream")
                frames.append(stream[pos : pos + pdu_len])
                pos += pdu_len
    return frames


def verify_wirespec(
    spec: WireSpec,
    flows: Sequence[FlowSession] = (),
    *,
    lua_code: str | None = None,
    trials: int = 100,
    seed: int = 0x57535043,
) -> OracleResult:
    validate_spec(spec)
    failures: list[str] = []
    frames_checked = 0

    # Gate 1: Schema Completeness & 100% Stream Coverage
    gate1_passed = True
    coverage_rate = 1.0
    extracted_frames: list[bytes] = []

    matching_flows = [fl for fl in flows if fl.transport == spec.transport]
    if flows and not matching_flows:
        gate1_passed = False
        coverage_rate = 0.0
        failures.append(f"Gate 1: no {spec.transport.upper()} flows found in capture")

    if spec.messages and all(
        len(m.fields) == 1 and m.fields[0].kind == ScalarKind.BYTES and m.fields[0].size == "eos"
        for m in spec.messages
    ):
        if matching_flows:
            gate1_passed = False
            coverage_rate = 0.5
            failures.append("Gate 1 rejected untyped bytes(eos) passthrough schema")

    if matching_flows:
        total_bytes = 0
        covered_bytes = 0
        for flow in matching_flows:
            if spec.transport == "udp" or spec.framing == "datagram":
                chunks = [t.data for t in flow.turns if t.data]
                total_bytes += sum(len(c) for c in chunks)
                try:
                    dissected = reassemble_and_dissect_stream(spec, chunks)
                    covered_bytes += sum(d["length"] for d in dissected)
                    frames_checked += len(dissected)
                    extracted_frames.extend(chunks)
                except WireSpecError as exc:
                    gate1_passed = False
                    failures.append(f"Gate 1 UDP dissection error: {exc}")
            else:
                for stream in (flow.c2s_stream, flow.s2c_stream):
                    if not stream:
                        continue
                    total_bytes += len(stream)
                    try:
                        dissected = reassemble_and_dissect_stream(spec, [stream])
                        covered_bytes += sum(d["length"] for d in dissected)
                        frames_checked += len(dissected)
                    except WireSpecError as exc:
                        gate1_passed = False
                        failures.append(f"Gate 1 TCP stream error: {exc}")
        if total_bytes > 0:
            flow_cov = covered_bytes / total_bytes
            coverage_rate = min(coverage_rate, flow_cov)
            if flow_cov < 1.0:
                gate1_passed = False
        if not extracted_frames and spec.transport == "tcp" and gate1_passed:
            try:
                extracted_frames = _extract_flow_frames(spec, matching_flows)
            except WireSpecError as exc:
                gate1_passed = False
                failures.append(f"Gate 1 frame extraction failed: {exc}")

    # Gate 2: Wireshark Lua Structural & Endianness Proof
    if lua_code is None:
        lua_code = generate_wireshark_lua(spec)
    lua_integrity_rate, lua_failures = _verify_lua_gate2(spec, lua_code)
    failures.extend(lua_failures)
    gate2_passed = lua_integrity_rate == 1.0

    # Gate 3: 100-Trial Adversarial TCP Fragmentation & Coalescing Fuzzer
    fuzzer_frames = list(extracted_frames)
    seen_opcodes = set()
    for fr in fuzzer_frames:
        try:
            d = dissect_frame_py(spec, fr)
            if d["opcode"] is not None:
                seen_opcodes.add(d["opcode"])
        except WireSpecError:
            pass

    synth_failed = False
    seq_counter = 100
    try:
        for msg in spec.messages:
            if msg.opcode not in seen_opcodes:
                fuzzer_frames.append(_synthesize_valid_frame(spec, msg, seq_counter))
                seq_counter += 1
        while len(fuzzer_frames) < 6 and spec.messages:
            msg = spec.messages[len(fuzzer_frames) % len(spec.messages)]
            fuzzer_frames.append(_synthesize_valid_frame(spec, msg, seq_counter))
            seq_counter += 1
        if not fuzzer_frames and not spec.messages:
            while len(fuzzer_frames) < 6:
                fuzzer_frames.append(_synthesize_valid_frame(spec, None, seq_counter))
                seq_counter += 1
        baseline = [dissect_frame_py(spec, fr) for fr in fuzzer_frames]
    except WireSpecError as exc:
        synth_failed = True
        baseline = []
        failures.append(f"Gate 3 synthesis/baseline failed: {exc}")

    if not matching_flows:
        frames_checked = len(baseline)

    rng = random.Random(seed)
    passed_trials = 0

    if synth_failed or not fuzzer_frames:
        if not synth_failed:
            failures.append("Gate 3: no frames available to verify")
        reassembly_pass_rate = 0.0
    elif spec.transport == "tcp" and spec.framing == "length_prefix":
        stream = b"".join(fuzzer_frames)
        for trial in range(trials):
            chunks: list[bytes] = []
            pos = 0
            if trial < 25:
                # Trials 0..24: 1-byte and 2-byte drip feed
                while pos < len(stream):
                    step = rng.choice((1, 2))
                    chunks.append(stream[pos : pos + step])
                    pos += step
            elif trial < 60:
                # Trials 25..59: random jittered MTU slices 1..19 bytes
                while pos < len(stream):
                    step = rng.randint(1, 19)
                    chunks.append(stream[pos : pos + step])
                    pos += step
            else:
                # Trials 60..99: coalesced multi-PDU jumbo chunks + tail splits
                while pos < len(stream):
                    if rng.random() < 0.65:
                        step = rng.randint(max(12, len(stream) // 3), max(12, len(stream)))
                    else:
                        step = rng.randint(1, 7)
                    chunks.append(stream[pos : pos + step])
                    pos += step
            try:
                recovered = reassemble_and_dissect_stream(spec, chunks)
                if _results_equal(recovered, baseline):
                    passed_trials += 1
                else:
                    failures.append(f"Trial {trial}: dissected output mismatch")
            except WireSpecError as exc:
                failures.append(f"Trial {trial}: {exc}")
        reassembly_pass_rate = passed_trials / trials if trials > 0 else 1.0
    else:
        # UDP datagram trials: interleaved empty chunks & datagram slicing
        for trial in range(trials):
            trial_frames = list(fuzzer_frames)
            if trial >= 25:
                rng.shuffle(trial_frames)
            expected = [dissect_frame_py(spec, fr) for fr in trial_frames]
            chunks = []
            for fr in trial_frames:
                if trial < 25 or rng.random() < 0.5:
                    chunks.append(b"")
                chunks.append(fr)
            try:
                recovered = reassemble_and_dissect_stream(spec, chunks)
                if _results_equal(recovered, expected):
                    passed_trials += 1
                else:
                    failures.append(f"Trial {trial}: UDP datagram mismatch")
            except WireSpecError as exc:
                failures.append(f"Trial {trial}: {exc}")
        reassembly_pass_rate = passed_trials / trials if trials > 0 else 1.0

    score = round(
        min(
            100.0,
            40.0 * coverage_rate + 20.0 * lua_integrity_rate + 40.0 * reassembly_pass_rate,
        ),
        2,
    )
    gate3_passed = (
        not synth_failed and bool(fuzzer_frames) and reassembly_pass_rate == 1.0 and score >= 85.0
    )
    passed = gate1_passed and gate2_passed and gate3_passed

    return OracleResult(
        score=score,
        passed=passed,
        coverage_rate=coverage_rate,
        lua_integrity_rate=lua_integrity_rate,
        reassembly_pass_rate=reassembly_pass_rate,
        gate1_passed=gate1_passed,
        gate2_passed=gate2_passed,
        gate3_passed=gate3_passed,
        frames_checked=frames_checked,
        failures=failures,
    )
