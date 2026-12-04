from __future__ import annotations

from wirespec.errors import KsySchemaError
from wirespec.models import (
    SCALAR_BYTE_SIZE,
    UNSIGNED_INT_KINDS,
    Endian,
    FieldSpec,
    ScalarKind,
    WireSpec,
    to_pascal,
    validate_spec,
)

_PY_TYPE: dict[ScalarKind, str] = {
    ScalarKind.U8: "int",
    ScalarKind.U16: "int",
    ScalarKind.U32: "int",
    ScalarKind.U64: "int",
    ScalarKind.I8: "int",
    ScalarKind.I16: "int",
    ScalarKind.I32: "int",
    ScalarKind.F32: "float",
    ScalarKind.F64: "float",
    ScalarKind.BYTES: "bytes",
    ScalarKind.STR: "str",
    ScalarKind.STRZ: "str",
}

_STRUCT_CH: dict[ScalarKind, str] = {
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


def _py_docstring_escape(text: str) -> str:
    out: list[str] = []
    for ch in text:
        if ch == "\\":
            out.append("\\\\")
        elif ch == '"':
            out.append('\\"')
        elif ch == "\n":
            out.append("\\n")
        elif ch == "\r":
            out.append("\\r")
        elif ch == "\t":
            out.append("\\t")
        elif ord(ch) < 0x20 or ord(ch) == 0x7F:
            out.append(f"\\x{ord(ch):02x}")
        else:
            out.append(ch)
    return "".join(out)


def _to_pascal(name: str) -> str:
    return to_pascal(name)


def _emit_py_field_read(
    lines: list[str],
    indent: str,
    f: FieldSpec,
    spec_endian: Endian,
    buf_var: str,
    bound_var: str,
    size_expr: str | None,
    target_var: str,
) -> None:
    eff = f.endian or spec_endian
    prefix = "<" if eff == Endian.LE else ">"

    if f.kind in SCALAR_BYTE_SIZE:
        sz = SCALAR_BYTE_SIZE[f.kind]
        fmt = f"{prefix}{_STRUCT_CH[f.kind]}"
        lines.append(f"{indent}if off + {sz} > {bound_var}:")
        lines.append(f'{indent}    raise ValueError("Truncated field {f.id}")')
        lines.append(f'{indent}{target_var} = struct.unpack_from("{fmt}", {buf_var}, off)[0]')
        if f.contents is not None:
            exp = repr(bytes(f.contents))
            lines.append(f"{indent}if {buf_var}[off : off + {sz}] != {exp}:")
            lines.append(f'{indent}    raise ValueError("Magic mismatch on {f.id}")')
        lines.append(f"{indent}off += {sz}")
    elif f.kind == ScalarKind.STRZ:
        lines.append(f"{indent}nul_idx = {buf_var}.find(b'\\x00', off, {bound_var})")
        lines.append(f"{indent}if nul_idx == -1:")
        lines.append(f'{indent}    raise ValueError("Unterminated strz {f.id}")')
        lines.append(
            f'{indent}{target_var} = {buf_var}[off:nul_idx].decode("utf-8", errors="replace")'
        )
        lines.append(f"{indent}off = nul_idx + 1")
    else:
        fixed_sz = f.fixed_byte_size()
        if f.size == "eos":
            sz_expr = f"{bound_var} - off"
        elif fixed_sz is not None:
            sz_expr = str(fixed_sz)
        elif isinstance(f.size, str):
            if size_expr is None:
                raise KsySchemaError(f"Unknown size reference {f.size!r} in field {f.id!r}")
            sz_expr = size_expr
        else:
            sz_expr = f"{bound_var} - off"
        lines.append(f"{indent}_sz = {sz_expr}")
        lines.append(f"{indent}if _sz < 0 or off + _sz > {bound_var}:")
        lines.append(f'{indent}    raise ValueError("Field {f.id} out of bounds")')
        lines.append(f"{indent}_raw = {buf_var}[off : off + _sz]")
        if f.contents is not None:
            exp = repr(bytes(f.contents))
            lines.append(f"{indent}if _raw != {exp}:")
            lines.append(f'{indent}    raise ValueError("Magic mismatch on {f.id}")')
        if f.kind == ScalarKind.STR:
            lines.append(f'{indent}{target_var} = _raw.decode("utf-8", errors="replace")')
        else:
            lines.append(f"{indent}{target_var} = _raw")
        lines.append(f"{indent}off += _sz")


def generate_python_codec(spec: WireSpec) -> str:
    validate_spec(spec)
    title = _py_docstring_escape(spec.title or spec.id)

    min_header_bytes = sum(hf.fixed_byte_size() or 0 for hf in spec.header_fields)
    trailer_bytes = sum(tf.fixed_byte_size() or 0 for tf in spec.trailer_fields)

    lines: list[str] = [
        f'"""Zero-dependency Python 3.10+ codec for {title}."""',
        "",
        "from __future__ import annotations",
        "",
        "import struct",
        "import zlib",
        "from dataclasses import dataclass",
        "from enum import IntEnum",
        "from typing import Any",
        "",
        f"DEFAULT_PORT = {spec.default_port}",
        f'TRANSPORT = "{spec.transport}"',
        f'FRAMING = "{spec.framing}"',
        f"MIN_HEADER_SIZE = {min_header_bytes}",
        f"TRAILER_SIZE = {trailer_bytes}",
        "# Frames claiming more than this are rejected instead of being",
        "# buffered forever; raise it if your protocol legitimately",
        "# sends larger PDUs.",
        "MAX_FRAME_SIZE = 16 * 1024 * 1024",
        "",
        "",
        "class Opcode(IntEnum):",
    ]
    if spec.messages:
        for msg in spec.messages:
            lines.append(f"    {msg.name.upper()} = 0x{msg.opcode:02x}")
    else:
        lines.append("    NONE = 0x00")

    lines.extend(["", "", "@dataclass(frozen=True)", "class FrameHeader:"])
    for hf in spec.header_fields:
        lines.append(f"    {hf.id}: {_PY_TYPE[hf.kind]}")

    if spec.trailer_fields:
        lines.extend(["", "", "@dataclass(frozen=True)", "class FrameTrailer:"])
        for tf in spec.trailer_fields:
            lines.append(f"    {tf.id}: {_PY_TYPE[tf.kind]}")

    msg_class_names: list[str] = []
    for msg in spec.messages:
        cname = _to_pascal(msg.name)
        msg_class_names.append(cname)
        lines.extend(["", "", "@dataclass(frozen=True)", f"class {cname}:"])
        if msg.fields:
            for mf in msg.fields:
                lines.append(f"    {mf.id}: {_PY_TYPE[mf.kind]}")
        else:
            lines.append("    pass")

    lines.extend(["", "", "@dataclass(frozen=True)", "class DissectedPacket:"])
    lines.append("    header: FrameHeader")
    lines.append("    opcode: int")
    lines.append("    body: Any")
    if spec.trailer_fields:
        lines.append("    trailer: FrameTrailer")

    lines.extend(["", "", "def dissect_frame(frame: bytes) -> DissectedPacket:"])
    lines.append("    if len(frame) < MIN_HEADER_SIZE + TRAILER_SIZE:")
    lines.append('        raise ValueError("Frame shorter than minimum header + trailer")')
    lines.append("    body_end = len(frame) - TRAILER_SIZE")
    lines.append("    off = 0")
    lines.append("    _hdr: dict[str, Any] = {}")

    seen_hdr: set[str] = set()
    for hf in spec.header_fields:
        if isinstance(hf.size, str) and hf.size != "eos":
            if hf.size not in seen_hdr:
                raise KsySchemaError(f"Unknown or forward size reference {hf.size!r} in {hf.id!r}")
            hdr_sz_expr: str | None = f'int(_hdr["{hf.size}"])'
        else:
            hdr_sz_expr = None
        _emit_py_field_read(
            lines, "    ", hf, spec.endian, "frame", "body_end", hdr_sz_expr, f'_hdr["{hf.id}"]'
        )
        seen_hdr.add(hf.id)

    len_field = next((hf for hf in spec.header_fields if hf.role == "length"), None)
    if len_field is not None:
        lines.append(f'    if int(_hdr["{len_field.id}"]) + {len_field.length_bias} != len(frame):')
        lines.append('        raise ValueError("Frame length mismatch")')

    lines.append("    _body_start = off")
    lines.append("    header = FrameHeader(**_hdr)")
    opcode_field = next((hf for hf in spec.header_fields if hf.role == "opcode"), None)
    if opcode_field is not None:
        lines.append(f"    opcode_val = int(header.{opcode_field.id})")
    else:
        lines.append("    opcode_val = 0")

    if spec.trailer_fields:
        lines.append("    off = body_end")
        lines.append("    _trl: dict[str, Any] = {}")
        seen_trl: set[str] = set()
        for tf in spec.trailer_fields:
            if tf.role == "crc32":
                lines.append("    _crc_input_end = off")
            if isinstance(tf.size, str) and tf.size != "eos":
                if tf.size in seen_trl:
                    trl_sz_expr: str | None = f'int(_trl["{tf.size}"])'
                elif tf.size in seen_hdr:
                    trl_sz_expr = f"int(header.{tf.size})"
                else:
                    raise KsySchemaError(
                        f"Unknown or forward size reference {tf.size!r} in trailer {tf.id!r}"
                    )
            else:
                trl_sz_expr = None
            _emit_py_field_read(
                lines,
                "    ",
                tf,
                spec.endian,
                "frame",
                "len(frame)",
                trl_sz_expr,
                f'_trl["{tf.id}"]',
            )
            seen_trl.add(tf.id)
            if tf.role == "crc32":
                lines.append("    _expected_crc = zlib.crc32(frame[:_crc_input_end]) & 0xFFFFFFFF")
                lines.append(f'    if int(_trl["{tf.id}"]) != _expected_crc:')
                lines.append('        raise ValueError("CRC32 checksum mismatch")')
        lines.append("    trailer = FrameTrailer(**_trl)")
        lines.append("    off = _body_start")

    lines.append("    body: Any = None")
    if spec.messages:
        if opcode_field is None:
            lines.append('    raise ValueError("No opcode field defined in header")')
        else:
            lines.append("    _body_vals: dict[str, Any] = {}")
            header_ids = {hf.id for hf in spec.header_fields}
            for idx, msg in enumerate(spec.messages):
                kw = "if" if idx == 0 else "elif"
                cname = _to_pascal(msg.name)
                lines.append(f"    {kw} opcode_val == 0x{msg.opcode:02x}:")
                seen_body: set[str] = set()
                if msg.fields:
                    for mf in msg.fields:
                        if isinstance(mf.size, str) and mf.size != "eos":
                            if mf.size in seen_body:
                                msg_sz_expr: str | None = f'int(_body_vals["{mf.size}"])'
                            elif mf.size in header_ids:
                                msg_sz_expr = f"int(header.{mf.size})"
                            else:
                                raise KsySchemaError(
                                    f"Unknown or forward size reference {mf.size!r} in {msg.name}.{mf.id}"
                                )
                        else:
                            msg_sz_expr = None
                        _emit_py_field_read(
                            lines,
                            "        ",
                            mf,
                            spec.endian,
                            "frame",
                            "body_end",
                            msg_sz_expr,
                            f'_body_vals["{mf.id}"]',
                        )
                        seen_body.add(mf.id)
                lines.append("        if off != body_end:")
                lines.append('            raise ValueError("Unconsumed trailing body bytes")')
                lines.append(f"        body = {cname}(**_body_vals)")
            lines.append("    else:")
            lines.append('        raise ValueError(f"Unknown opcode: 0x{opcode_val:02x}")')

    if spec.trailer_fields:
        lines.append(
            "    return DissectedPacket(header=header, opcode=opcode_val, body=body, trailer=trailer)"
        )
    else:
        lines.append("    return DissectedPacket(header=header, opcode=opcode_val, body=body)")

    # StreamFramer
    lines.extend(["", "", "class StreamFramer:"])
    lines.append("    def __init__(self, max_frame_size: int = MAX_FRAME_SIZE) -> None:")
    lines.append("        self._buf = bytearray()")
    lines.append("        self._start = 0")
    lines.append("        self._max_frame_size = max_frame_size")
    lines.append("")
    lines.append("    @property")
    lines.append("    def pending_bytes(self) -> int:")
    lines.append("        return len(self._buf) - self._start")
    lines.append("")
    lines.append("    def reset(self) -> None:")
    lines.append("        self._buf.clear()")
    lines.append("        self._start = 0")
    lines.append("")
    lines.append("    def feed(self, chunk: bytes) -> list[DissectedPacket]:")
    if spec.transport == "tcp" and spec.framing == "length_prefix":
        len_off = 0
        tcp_len_field: FieldSpec | None = None
        for hf in spec.header_fields:
            if hf.role == "length":
                tcp_len_field = hf
                break
            fsz = hf.fixed_byte_size()
            if fsz is None:
                raise KsySchemaError(
                    f"Variable-sized header field {hf.id!r} cannot precede length field"
                )
            len_off += fsz
        if tcp_len_field is None or tcp_len_field.kind not in UNSIGNED_INT_KINDS:
            raise KsySchemaError(
                "TCP length_prefix spec requires an unsigned integer length header field"
            )
        len_sz = SCALAR_BYTE_SIZE[tcp_len_field.kind]
        len_eff = tcp_len_field.endian or spec.endian
        len_fmt = ("<" if len_eff == Endian.LE else ">") + _STRUCT_CH[tcp_len_field.kind]
        # Offset-based consumption: deleting each frame from the front
        # of the bytearray (the old code) memmoved the whole remainder
        # per frame, making stream reassembly quadratic.
        lines.append("        if chunk:")
        lines.append("            self._buf.extend(chunk)")
        lines.append("        out: list[DissectedPacket] = []")
        lines.append(f"        while len(self._buf) - self._start >= {len_off + len_sz}:")
        lines.append(
            f'            raw_len = struct.unpack_from("{len_fmt}", self._buf, self._start + {len_off})[0]'
        )
        lines.append(f"            pdu_len = int(raw_len) + {tcp_len_field.length_bias}")
        lines.append(
            f"            if pdu_len < max({len_off + len_sz}, MIN_HEADER_SIZE + TRAILER_SIZE):"
        )
        lines.append('                raise ValueError("Invalid PDU length")')
        lines.append("            if pdu_len > self._max_frame_size:")
        lines.append('                raise ValueError("PDU length exceeds MAX_FRAME_SIZE")')
        lines.append("            if len(self._buf) - self._start < pdu_len:")
        lines.append("                break")
        lines.append("            frame = bytes(self._buf[self._start : self._start + pdu_len])")
        lines.append("            self._start += pdu_len")
        lines.append("            out.append(dissect_frame(frame))")
        lines.append("        if self._start == len(self._buf):")
        lines.append("            self._buf.clear()")
        lines.append("            self._start = 0")
        lines.append("        elif self._start >= 65536 and self._start * 2 >= len(self._buf):")
        lines.append("            del self._buf[: self._start]")
        lines.append("            self._start = 0")
        lines.append("        return out")
    else:
        lines.append("        if not chunk:")
        lines.append("            return []")
        lines.append("        return [dissect_frame(chunk)]")

    lines.append("")
    return "\n".join(lines)
