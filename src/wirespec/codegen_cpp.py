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

_CPP_UNSIGNED_TYPE: dict[ScalarKind, str] = {
    ScalarKind.U8: "std::uint8_t",
    ScalarKind.U16: "std::uint16_t",
    ScalarKind.U32: "std::uint32_t",
    ScalarKind.U64: "std::uint64_t",
}


def _cpp_comment_sanitize(text: str) -> str:
    cleaned = "".join(
        " " if ch in ("\r", "\n") or ord(ch) < 0x20 or ord(ch) == 0x7F else ch for ch in text
    )
    return cleaned.replace("??/", "?? /").rstrip(" \t\\")


def _to_pascal(name: str) -> str:
    return to_pascal(name)


def _emit_checked_total_len(
    raw_expr: str,
    raw_kind: ScalarKind,
    length_bias: int,
    out_var: str,
    suffix: str,
    indent: str,
) -> list[str]:
    raw_cpp = _CPP_UNSIGNED_TYPE[raw_kind]
    raw_sz = f"raw_sz_{suffix}"
    bias_var = f"kBias_{suffix}"
    lines: list[str] = [
        f"{indent}if constexpr (sizeof({raw_cpp}) > sizeof(std::size_t)) {{",
        f"{indent}    if ({raw_expr} > static_cast<{raw_cpp}>(std::numeric_limits<std::size_t>::max())) return std::nullopt;",
        f"{indent}}}",
        f"{indent}const std::size_t {raw_sz} = static_cast<std::size_t>({raw_expr});",
    ]
    if length_bias > 0:
        lines.extend(
            [
                f"{indent}if constexpr (static_cast<std::uint64_t>({length_bias}ull) > static_cast<std::uint64_t>(std::numeric_limits<std::size_t>::max())) {{",
                f"{indent}    return std::nullopt;",
                f"{indent}}}",
                f"{indent}constexpr std::size_t {bias_var} = static_cast<std::size_t>({length_bias}ull);",
                f"{indent}if ({raw_sz} > std::numeric_limits<std::size_t>::max() - {bias_var}) return std::nullopt;",
                f"{indent}const std::size_t {out_var} = {raw_sz} + {bias_var};",
            ]
        )
    elif length_bias < 0:
        neg_bias = -length_bias
        lines.extend(
            [
                f"{indent}if constexpr (static_cast<std::uint64_t>({neg_bias}ull) > static_cast<std::uint64_t>(std::numeric_limits<std::size_t>::max())) {{",
                f"{indent}    return std::nullopt;",
                f"{indent}}}",
                f"{indent}constexpr std::size_t {bias_var} = static_cast<std::size_t>({neg_bias}ull);",
                f"{indent}if ({raw_sz} < {bias_var}) return std::nullopt;",
                f"{indent}const std::size_t {out_var} = {raw_sz} - {bias_var};",
            ]
        )
    else:
        lines.append(f"{indent}const std::size_t {out_var} = {raw_sz};")
    lines.append(
        f"{indent}if constexpr (kMinHeaderSize + kTrailerSize > 0u) {{ if ({out_var} < kMinHeaderSize + kTrailerSize) return std::nullopt; }}"
    )
    return lines


def _cpp_field_type(f: FieldSpec) -> str:
    if f.contents is not None and f.kind == ScalarKind.BYTES:
        n = len(f.contents)
        return f"std::array<std::uint8_t, {n}>"
    mapping = {
        ScalarKind.U8: "std::uint8_t",
        ScalarKind.U16: "std::uint16_t",
        ScalarKind.U32: "std::uint32_t",
        ScalarKind.U64: "std::uint64_t",
        ScalarKind.I8: "std::int8_t",
        ScalarKind.I16: "std::int16_t",
        ScalarKind.I32: "std::int32_t",
        ScalarKind.F32: "float",
        ScalarKind.F64: "double",
        ScalarKind.STR: "std::string_view",
        ScalarKind.STRZ: "std::string_view",
        ScalarKind.BYTES: "std::span<const std::uint8_t>",
    }
    return mapping[f.kind]


def _cursor_read_expr(
    f: FieldSpec,
    spec_endian: Endian,
    target: str,
    var_prefix: str,
    size_expr_resolver: dict[str, tuple[str, ScalarKind]],
    cursor_var: str = "cur",
) -> list[str]:
    eff = f.endian or spec_endian
    suf = "le" if eff == Endian.LE else "be"
    lines: list[str] = []
    vname = f"{var_prefix}_{f.id}"

    if f.contents is not None and f.kind == ScalarKind.BYTES:
        n = len(f.contents)
        lines.append(f"auto s_{vname} = {cursor_var}.read_slice({n}u);")
        lines.append(f"if (!s_{vname}) return std::nullopt;")
        for idx, b in enumerate(f.contents):
            lines.append(f"if ((*s_{vname})[{idx}u] != 0x{b:02x}u) return std::nullopt;")
            lines.append(f"{target}[{idx}u] = (*s_{vname})[{idx}u];")
        return lines

    if f.contents is not None and f.kind in SCALAR_BYTE_SIZE:
        n = len(f.contents)
        lines.append(f"if ({cursor_var}.remaining() < {n}u) return std::nullopt;")
        for idx, b in enumerate(f.contents):
            lines.append(
                f"if ({cursor_var}.buf[{cursor_var}.pos + {idx}u] != 0x{b:02x}u) return std::nullopt;"
            )

    if f.kind == ScalarKind.U8:
        lines.append(f"auto {vname} = {cursor_var}.read_u8();")
    elif f.kind == ScalarKind.I8:
        lines.append(f"auto {vname} = {cursor_var}.read_i8();")
    elif f.kind == ScalarKind.U16:
        lines.append(f"auto {vname} = {cursor_var}.read_u16_{suf}();")
    elif f.kind == ScalarKind.I16:
        lines.append(f"auto {vname} = {cursor_var}.read_i16_{suf}();")
    elif f.kind == ScalarKind.U32:
        lines.append(f"auto {vname} = {cursor_var}.read_u32_{suf}();")
    elif f.kind == ScalarKind.I32:
        lines.append(f"auto {vname} = {cursor_var}.read_i32_{suf}();")
    elif f.kind == ScalarKind.U64:
        lines.append(f"auto {vname} = {cursor_var}.read_u64_{suf}();")
    elif f.kind == ScalarKind.F32:
        lines.append(f"auto {vname} = {cursor_var}.read_f32_{suf}();")
    elif f.kind == ScalarKind.F64:
        lines.append(f"auto {vname} = {cursor_var}.read_f64_{suf}();")
    elif f.kind == ScalarKind.STRZ:
        lines.append(f"auto {vname} = {cursor_var}.read_cstr();")
    elif f.kind in (ScalarKind.STR, ScalarKind.BYTES):
        read_fn = "read_str" if f.kind == ScalarKind.STR else "read_slice"
        fixed_sz = f.fixed_byte_size()
        if f.size == "eos":
            lines.append(f"auto {vname} = {cursor_var}.{read_fn}({cursor_var}.remaining());")
        elif fixed_sz is not None:
            lines.append(f"auto {vname} = {cursor_var}.{read_fn}({fixed_sz}u);")
        elif isinstance(f.size, str):
            if f.size not in size_expr_resolver:
                raise KsySchemaError(f"Unknown size reference {f.size!r} in field {f.id!r}")
            sz_expr, sz_kind = size_expr_resolver[f.size]
            if sz_kind in (ScalarKind.I8, ScalarKind.I16, ScalarKind.I32):
                lines.append(f"if ({sz_expr} < 0) return std::nullopt;")
            elif sz_kind == ScalarKind.U64:
                lines.append("if constexpr (sizeof(std::uint64_t) > sizeof(std::size_t)) {")
                lines.append(
                    f"    if ({sz_expr} > static_cast<std::uint64_t>(std::numeric_limits<std::size_t>::max())) return std::nullopt;"
                )
                lines.append("}")
            lines.append(
                f"auto {vname} = {cursor_var}.{read_fn}(static_cast<std::size_t>({sz_expr}));"
            )
        else:
            lines.append(f"auto {vname} = {cursor_var}.{read_fn}({cursor_var}.remaining());")

    lines.append(f"if (!{vname}) return std::nullopt;")
    if f.contents is not None and f.kind == ScalarKind.STR:
        lines.append(f"if ({vname}->size() != {len(f.contents)}u) return std::nullopt;")
        for idx, b in enumerate(f.contents):
            lines.append(
                f"if (static_cast<std::uint8_t>((*{vname})[{idx}u]) != 0x{b:02x}u) return std::nullopt;"
            )
    lines.append(f"{target} = *{vname};")
    return lines


def _runtime_helpers_block() -> list[str]:
    return [
        "#ifndef WIRESPEC_GEN_RUNTIME_HELPERS",
        "#define WIRESPEC_GEN_RUNTIME_HELPERS",
        "",
        "struct ByteCursor {",
        "    std::span<const std::uint8_t> buf{};",
        "    std::size_t pos = 0;",
        "",
        "    [[nodiscard]] std::size_t remaining() const noexcept {",
        "        return pos <= buf.size() ? (buf.size() - pos) : 0u;",
        "    }",
        "",
        "    [[nodiscard]] std::optional<std::uint8_t> read_u8() noexcept {",
        "        if (remaining() < 1u) return std::nullopt;",
        "        return buf[pos++];",
        "    }",
        "",
        "    [[nodiscard]] std::optional<std::int8_t> read_i8() noexcept {",
        "        auto v = read_u8();",
        "        if (!v) return std::nullopt;",
        "        return static_cast<std::int8_t>(*v);",
        "    }",
        "",
        "    [[nodiscard]] std::optional<std::uint16_t> read_u16_le() noexcept {",
        "        if (remaining() < 2u) return std::nullopt;",
        "        std::uint16_t v = static_cast<std::uint16_t>(buf[pos])",
        "            | (static_cast<std::uint16_t>(buf[pos + 1u]) << 8u);",
        "        pos += 2u;",
        "        return v;",
        "    }",
        "",
        "    [[nodiscard]] std::optional<std::uint16_t> read_u16_be() noexcept {",
        "        if (remaining() < 2u) return std::nullopt;",
        "        std::uint16_t v = (static_cast<std::uint16_t>(buf[pos]) << 8u)",
        "            | static_cast<std::uint16_t>(buf[pos + 1u]);",
        "        pos += 2u;",
        "        return v;",
        "    }",
        "",
        "    [[nodiscard]] std::optional<std::int16_t> read_i16_le() noexcept {",
        "        auto v = read_u16_le();",
        "        if (!v) return std::nullopt;",
        "        return static_cast<std::int16_t>(*v);",
        "    }",
        "",
        "    [[nodiscard]] std::optional<std::int16_t> read_i16_be() noexcept {",
        "        auto v = read_u16_be();",
        "        if (!v) return std::nullopt;",
        "        return static_cast<std::int16_t>(*v);",
        "    }",
        "",
        "    [[nodiscard]] std::optional<std::uint32_t> read_u32_le() noexcept {",
        "        if (remaining() < 4u) return std::nullopt;",
        "        std::uint32_t v = static_cast<std::uint32_t>(buf[pos])",
        "            | (static_cast<std::uint32_t>(buf[pos + 1u]) << 8u)",
        "            | (static_cast<std::uint32_t>(buf[pos + 2u]) << 16u)",
        "            | (static_cast<std::uint32_t>(buf[pos + 3u]) << 24u);",
        "        pos += 4u;",
        "        return v;",
        "    }",
        "",
        "    [[nodiscard]] std::optional<std::uint32_t> read_u32_be() noexcept {",
        "        if (remaining() < 4u) return std::nullopt;",
        "        std::uint32_t v = (static_cast<std::uint32_t>(buf[pos]) << 24u)",
        "            | (static_cast<std::uint32_t>(buf[pos + 1u]) << 16u)",
        "            | (static_cast<std::uint32_t>(buf[pos + 2u]) << 8u)",
        "            | static_cast<std::uint32_t>(buf[pos + 3u]);",
        "        pos += 4u;",
        "        return v;",
        "    }",
        "",
        "    [[nodiscard]] std::optional<std::int32_t> read_i32_le() noexcept {",
        "        auto v = read_u32_le();",
        "        if (!v) return std::nullopt;",
        "        return static_cast<std::int32_t>(*v);",
        "    }",
        "",
        "    [[nodiscard]] std::optional<std::int32_t> read_i32_be() noexcept {",
        "        auto v = read_u32_be();",
        "        if (!v) return std::nullopt;",
        "        return static_cast<std::int32_t>(*v);",
        "    }",
        "",
        "    [[nodiscard]] std::optional<std::uint64_t> read_u64_le() noexcept {",
        "        if (remaining() < 8u) return std::nullopt;",
        "        std::uint64_t v = 0;",
        "        for (std::size_t i = 0; i < 8u; ++i) {",
        "            v |= (static_cast<std::uint64_t>(buf[pos + i]) << (i * 8u));",
        "        }",
        "        pos += 8u;",
        "        return v;",
        "    }",
        "",
        "    [[nodiscard]] std::optional<std::uint64_t> read_u64_be() noexcept {",
        "        if (remaining() < 8u) return std::nullopt;",
        "        std::uint64_t v = 0;",
        "        for (std::size_t i = 0; i < 8u; ++i) {",
        "            v = (v << 8u) | static_cast<std::uint64_t>(buf[pos + i]);",
        "        }",
        "        pos += 8u;",
        "        return v;",
        "    }",
        "",
        "    [[nodiscard]] std::optional<float> read_f32_le() noexcept {",
        "        auto raw = read_u32_le();",
        "        if (!raw) return std::nullopt;",
        "        float out = 0.0f;",
        "        std::memcpy(&out, &(*raw), sizeof(float));",
        "        return out;",
        "    }",
        "",
        "    [[nodiscard]] std::optional<float> read_f32_be() noexcept {",
        "        auto raw = read_u32_be();",
        "        if (!raw) return std::nullopt;",
        "        float out = 0.0f;",
        "        std::memcpy(&out, &(*raw), sizeof(float));",
        "        return out;",
        "    }",
        "",
        "    [[nodiscard]] std::optional<double> read_f64_le() noexcept {",
        "        auto raw = read_u64_le();",
        "        if (!raw) return std::nullopt;",
        "        double out = 0.0;",
        "        std::memcpy(&out, &(*raw), sizeof(double));",
        "        return out;",
        "    }",
        "",
        "    [[nodiscard]] std::optional<double> read_f64_be() noexcept {",
        "        auto raw = read_u64_be();",
        "        if (!raw) return std::nullopt;",
        "        double out = 0.0;",
        "        std::memcpy(&out, &(*raw), sizeof(double));",
        "        return out;",
        "    }",
        "",
        "    [[nodiscard]] std::optional<std::span<const std::uint8_t>> read_slice(std::size_t n) noexcept {",
        "        if (remaining() < n) return std::nullopt;",
        "        auto s = buf.subspan(pos, n);",
        "        pos += n;",
        "        return s;",
        "    }",
        "",
        "    [[nodiscard]] std::optional<std::string_view> read_str(std::size_t n) noexcept {",
        "        auto s = read_slice(n);",
        "        if (!s) return std::nullopt;",
        "        return std::string_view(reinterpret_cast<const char*>(s->data()), s->size());",
        "    }",
        "",
        "    [[nodiscard]] std::optional<std::string_view> read_cstr() noexcept {",
        "        std::size_t cur_pos = pos;",
        "        while (cur_pos < buf.size() && buf[cur_pos] != 0u) {",
        "            ++cur_pos;",
        "        }",
        "        if (cur_pos >= buf.size()) return std::nullopt;",
        "        std::size_t slen = cur_pos - pos;",
        "        std::string_view sv(reinterpret_cast<const char*>(buf.data() + pos), slen);",
        "        pos = cur_pos + 1u;",
        "        return sv;",
        "    }",
        "};",
        "",
        "[[nodiscard]] inline std::uint32_t crc32_ieee(std::span<const std::uint8_t> data) noexcept {",
        "    std::uint32_t crc = 0xFFFFFFFFu;",
        "    for (std::uint8_t b : data) {",
        "        crc ^= static_cast<std::uint32_t>(b);",
        "        for (int k = 0; k < 8; ++k) {",
        "            std::uint32_t mask = static_cast<std::uint32_t>(-static_cast<std::int32_t>(crc & 1u));",
        "            crc = (crc >> 1u) ^ (0xEDB88320u & mask);",
        "        }",
        "    }",
        "    return ~crc;",
        "}",
        "",
        "#endif // WIRESPEC_GEN_RUNTIME_HELPERS",
        "",
    ]


def generate_cpp_dissector(spec: WireSpec) -> str:
    validate_spec(spec)
    pid = spec.id
    title = _cpp_comment_sanitize(spec.title or pid)

    min_header_bytes = sum(hf.fixed_byte_size() or 0 for hf in spec.header_fields)
    trailer_bytes = sum(tf.fixed_byte_size() or 0 for tf in spec.trailer_fields)

    lines: list[str] = [
        "#pragma once",
        f"// Generated by wirespec for {title}",
        "",
        "#include <array>",
        "#include <cstddef>",
        "#include <cstdint>",
        "#include <cstring>",
        "#include <limits>",
        "#include <optional>",
        "#include <span>",
        "#include <string_view>",
        "#include <variant>",
        "",
        "namespace wirespec_gen {",
        "",
    ]
    lines.extend(_runtime_helpers_block())
    lines.append(f"namespace {pid}_proto {{")
    lines.append("")
    lines.append(f"inline constexpr std::uint16_t kDefaultPort = {spec.default_port}u;")
    lines.append(f"inline constexpr std::size_t kMinHeaderSize = {min_header_bytes}u;")
    lines.append(f"inline constexpr std::size_t kTrailerSize = {trailer_bytes}u;")
    lines.append("")

    # Opcode enum
    lines.append("enum class Opcode : std::uint32_t {")
    for msg in spec.messages:
        lines.append(f"    {_to_pascal(msg.name)} = 0x{msg.opcode:02x}u,")
    lines.append("};")
    lines.append("")

    # FrameHeader struct
    lines.append("struct FrameHeader {")
    for hf in spec.header_fields:
        lines.append(f"    {_cpp_field_type(hf)} {hf.id}{{}};")
    lines.append("};")
    lines.append("")

    # FrameTrailer struct (if any)
    if spec.trailer_fields:
        lines.append("struct FrameTrailer {")
        for tf in spec.trailer_fields:
            lines.append(f"    {_cpp_field_type(tf)} {tf.id}{{}};")
        lines.append("};")
        lines.append("")

    # Per-message zero-copy View structs
    view_names: list[str] = []
    for msg in spec.messages:
        vname = f"{_to_pascal(msg.name)}View"
        view_names.append(vname)
        lines.append(f"struct {vname} {{")
        for mf in msg.fields:
            lines.append(f"    {_cpp_field_type(mf)} {mf.id}{{}};")
        lines.append("};")
        lines.append("")

    variant_items = ["std::monostate"] + view_names
    lines.append(f"using PayloadVariant = std::variant<{', '.join(variant_items)}>;")
    lines.append("")

    lines.append("struct DissectedPacket {")
    lines.append("    FrameHeader header{};")
    lines.append("    Opcode opcode{};")
    lines.append("    PayloadVariant payload{};")
    if spec.trailer_fields:
        lines.append("    FrameTrailer trailer{};")
    lines.append("};")
    lines.append("")

    # peek_frame_size
    lines.append(
        "[[nodiscard]] inline std::optional<std::size_t> peek_frame_size(std::span<const std::uint8_t> buf) noexcept {"
    )
    if spec.transport == "tcp" and spec.framing == "length_prefix":
        len_off = 0
        len_field: FieldSpec | None = None
        for hf in spec.header_fields:
            if hf.role == "length":
                len_field = hf
                break
            fsz = hf.fixed_byte_size()
            if fsz is None:
                raise KsySchemaError(
                    f"Variable-sized header field {hf.id!r} cannot precede length field"
                )
            len_off += fsz
        if len_field is None or len_field.kind not in UNSIGNED_INT_KINDS:
            raise KsySchemaError(
                "TCP length_prefix spec requires an unsigned integer length header field"
            )
        len_sz = SCALAR_BYTE_SIZE[len_field.kind]
        len_eff = len_field.endian or spec.endian
        suf = "le" if len_eff == Endian.LE else "be"
        len_fn_map = {
            ScalarKind.U8: "read_u8",
            ScalarKind.U16: f"read_u16_{suf}",
            ScalarKind.U32: f"read_u32_{suf}",
            ScalarKind.U64: f"read_u64_{suf}",
        }
        len_fn = len_fn_map[len_field.kind]
        lines.append(f"    if (buf.size() < {len_off + len_sz}u) return std::nullopt;")

        # Check magic bytes if located before length field
        check_off = 0
        for hf in spec.header_fields:
            if hf.id == len_field.id:
                break
            if hf.contents is not None:
                for bidx, bval in enumerate(hf.contents):
                    lines.append(
                        f"    if (buf[{check_off + bidx}u] != 0x{bval:02x}u) return std::nullopt;"
                    )
            fsz = hf.fixed_byte_size()
            assert fsz is not None
            check_off += fsz

        lines.append(f"    ByteCursor cur{{buf, {len_off}u}};")
        lines.append(f"    auto raw_len = cur.{len_fn}();")
        lines.append("    if (!raw_len) return std::nullopt;")
        lines.extend(
            _emit_checked_total_len(
                "*raw_len", len_field.kind, len_field.length_bias, "total", "peek", "    "
            )
        )
        lines.append("    return total;")
    else:
        lines.append(
            "    if constexpr (kMinHeaderSize + kTrailerSize > 0u) { if (buf.size() < kMinHeaderSize + kTrailerSize) return std::nullopt; }"
        )
        check_off = 0
        for hf in spec.header_fields:
            fsz = hf.fixed_byte_size()
            if fsz is None:
                break
            if hf.contents is not None:
                for bidx, bval in enumerate(hf.contents):
                    lines.append(
                        f"    if (buf[{check_off + bidx}u] != 0x{bval:02x}u) return std::nullopt;"
                    )
            check_off += fsz
        lines.append("    return buf.size();")
    lines.append("}")
    lines.append("")

    # dissect_frame
    opcode_field = next((hf for hf in spec.header_fields if hf.role == "opcode"), None)
    lines.append(
        "[[nodiscard]] inline std::optional<DissectedPacket> dissect_frame(std::span<const std::uint8_t> frame) noexcept {"
    )
    lines.append(
        "    if constexpr (kMinHeaderSize + kTrailerSize > 0u) { if (frame.size() < kMinHeaderSize + kTrailerSize) return std::nullopt; }"
    )
    lines.append("    auto expected_sz = peek_frame_size(frame);")
    lines.append("    if (!expected_sz || *expected_sz != frame.size()) return std::nullopt;")
    lines.append("    const std::size_t body_end = frame.size() - kTrailerSize;")
    lines.append("    ByteCursor cur{frame.subspan(0u, body_end), 0u};")
    lines.append("    DissectedPacket pkt{};")
    if opcode_field is not None:
        lines.append("    std::uint32_t opcode_raw = 0u;")

    hdr_resolver: dict[str, tuple[str, ScalarKind]] = {}
    for hf in spec.header_fields:
        for stmt in _cursor_read_expr(hf, spec.endian, f"pkt.header.{hf.id}", "vh", hdr_resolver):
            lines.append(f"    {stmt}")
        hdr_resolver[hf.id] = (f"pkt.header.{hf.id}", hf.kind)
        if hf.role == "length":
            lines.append("    {")
            lines.extend(
                _emit_checked_total_len(
                    f"pkt.header.{hf.id}",
                    hf.kind,
                    hf.length_bias,
                    f"total_{hf.id}",
                    f"hdr_{hf.id}",
                    "        ",
                )
            )
            lines.append(f"        if (total_{hf.id} != frame.size()) return std::nullopt;")
            lines.append("    }")
        if hf.role == "opcode":
            lines.append(f"    opcode_raw = static_cast<std::uint32_t>(pkt.header.{hf.id});")
            lines.append("    pkt.opcode = static_cast<Opcode>(opcode_raw);")

    if spec.trailer_fields:
        lines.append("    {")
        lines.append("        ByteCursor tcur{frame.subspan(body_end), 0u};")
        trl_resolver = dict(hdr_resolver)
        for tf in spec.trailer_fields:
            if tf.role == "crc32":
                eff = tf.endian or spec.endian
                suf = "le" if eff == Endian.LE else "be"
                lines.append("        const std::size_t crc_input_len = body_end + tcur.pos;")
                lines.append(f"        auto vt_{tf.id} = tcur.read_u32_{suf}();")
                lines.append(f"        if (!vt_{tf.id}) return std::nullopt;")
                lines.append(
                    f"        if (crc32_ieee(frame.subspan(0u, crc_input_len)) != *vt_{tf.id}) return std::nullopt;"
                )
                lines.append(f"        pkt.trailer.{tf.id} = *vt_{tf.id};")
            else:
                for stmt in _cursor_read_expr(
                    tf,
                    spec.endian,
                    f"pkt.trailer.{tf.id}",
                    "vt",
                    trl_resolver,
                    cursor_var="tcur",
                ):
                    lines.append(f"        {stmt}")
            trl_resolver[tf.id] = (f"pkt.trailer.{tf.id}", tf.kind)
        lines.append("    }")

    if spec.messages:
        if opcode_field is None:
            lines.append("    (void)cur;")
            lines.append("    (void)pkt;")
            lines.append("    return std::nullopt;")
        else:
            lines.append("    switch (opcode_raw) {")
            for msg in spec.messages:
                vname = f"{_to_pascal(msg.name)}View"
                msg_resolver = dict(hdr_resolver)
                lines.append(f"    case 0x{msg.opcode:02x}u: {{")
                lines.append(f"        {vname} view{{}};")
                for mf in msg.fields:
                    for stmt in _cursor_read_expr(
                        mf, spec.endian, f"view.{mf.id}", f"vm_{msg.name}", msg_resolver
                    ):
                        lines.append(f"        {stmt}")
                    msg_resolver[mf.id] = (f"view.{mf.id}", mf.kind)
                lines.append("        if (cur.remaining() != 0u) return std::nullopt;")
                lines.append("        pkt.payload = view;")
                lines.append("        break;")
                lines.append("    }")
            lines.append("    default:")
            lines.append("        return std::nullopt;")
            lines.append("    }")
            lines.append("    return pkt;")
    else:
        if opcode_field is not None:
            lines.append("    (void)opcode_raw;")
        lines.append("    return pkt;")
    lines.append("}")
    lines.append("")
    lines.append(f"}} // namespace {pid}_proto")
    lines.append("} // namespace wirespec_gen")
    lines.append("")
    return "\n".join(lines)
