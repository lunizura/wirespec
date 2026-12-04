from __future__ import annotations

from wirespec.errors import KsySchemaError
from wirespec.models import (
    SCALAR_BYTE_SIZE,
    UNSIGNED_INT_KINDS,
    Endian,
    FieldSpec,
    ScalarKind,
    WireSpec,
    validate_spec,
)


def _lua_escape(text: str) -> str:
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
            out.append(f"\\{ord(ch):03d}")
        else:
            out.append(ch)
    return "".join(out)


def _lua_comment_sanitize(text: str) -> str:
    return "".join(
        " " if ch in ("\r", "\n") or ord(ch) < 0x20 or ord(ch) == 0x7F else ch for ch in text
    )


def lua_field_var_names(spec: WireSpec) -> dict[tuple[str, str], str]:
    """Map (scope, field_id) -> unique Lua local name for its ProtoField.

    The naive f_{scope}_{id} collides across scopes: message ``a_b``
    field ``c`` and message ``a`` field ``b_c`` both become ``f_a_b_c``,
    silently shadowing one ProtoField with the other. Collisions get a
    numeric suffix; the common case keeps the readable name.
    """
    scopes: list[tuple[str, list[FieldSpec]]] = (
        [("header", spec.header_fields)]
        + [(msg.name, msg.fields) for msg in spec.messages]
        + [("trailer", spec.trailer_fields)]
    )
    names: dict[tuple[str, str], str] = {}
    used: set[str] = set()
    for scope, fields in scopes:
        for f in fields:
            base = f"f_{scope}_{f.id}"
            var_name = base
            suffix = 2
            while var_name in used:
                var_name = f"{base}_{suffix}"
                suffix += 1
            used.add(var_name)
            names[(scope, f.id)] = var_name
    return names


def _protofield_decl(
    proto_id: str,
    scope: str,
    f: FieldSpec,
    enum_var: str | None,
    var_name: str,
) -> tuple[str, str]:
    abbr = f"{proto_id}.{scope}.{f.id}"
    label = f.id

    if f.kind == ScalarKind.U8:
        ws_type = "uint8"
        base = "base.HEX" if (f.role in ("opcode", "crc32") or enum_var) else "base.DEC"
    elif f.kind == ScalarKind.U16:
        ws_type = "uint16"
        base = "base.HEX" if (f.role in ("opcode", "crc32") or enum_var) else "base.DEC"
    elif f.kind == ScalarKind.U32:
        ws_type = "uint32"
        base = "base.HEX" if (f.role in ("opcode", "crc32") or enum_var) else "base.DEC"
    elif f.kind == ScalarKind.U64:
        ws_type = "uint64"
        base = "base.DEC"
    elif f.kind == ScalarKind.I8:
        ws_type = "int8"
        base = "base.DEC"
    elif f.kind == ScalarKind.I16:
        ws_type = "int16"
        base = "base.DEC"
    elif f.kind == ScalarKind.I32:
        ws_type = "int32"
        base = "base.DEC"
    elif f.kind == ScalarKind.F32:
        return var_name, f'local {var_name} = ProtoField.float("{abbr}", "{label}")'
    elif f.kind == ScalarKind.F64:
        return var_name, f'local {var_name} = ProtoField.double("{abbr}", "{label}")'
    elif f.kind == ScalarKind.STR:
        return var_name, f'local {var_name} = ProtoField.string("{abbr}", "{label}")'
    elif f.kind == ScalarKind.STRZ:
        return var_name, f'local {var_name} = ProtoField.stringz("{abbr}", "{label}")'
    else:
        return var_name, f'local {var_name} = ProtoField.bytes("{abbr}", "{label}", base.NONE)'

    if enum_var:
        return (
            var_name,
            f'local {var_name} = ProtoField.{ws_type}("{abbr}", "{label}", {base}, {enum_var})',
        )
    return var_name, f'local {var_name} = ProtoField.{ws_type}("{abbr}", "{label}", {base})'


def _emit_field_parse(
    lines: list[str],
    indent: str,
    scope: str,
    f: FieldSpec,
    spec_endian: Endian,
    bound_expr: str,
    capture_var: str | None = None,
    var_name: str = "",
) -> None:
    if not var_name:
        var_name = f"f_{scope}_{f.id}"
    eff_endian = f.endian or spec_endian

    if f.kind in SCALAR_BYTE_SIZE:
        sz = SCALAR_BYTE_SIZE[f.kind]
        is_multibyte = sz > 1
        add_fn = "add_le" if (is_multibyte and eff_endian == Endian.LE) else "add"
        lines.append(f"{indent}if off + {sz} > {bound_expr} then return off end")
        lines.append(f"{indent}subtree:{add_fn}({var_name}, buffer(off, {sz}))")
        if capture_var is not None:
            if sz == 8:
                reader = "le_uint64():tonumber" if eff_endian == Endian.LE else "uint64():tonumber"
            elif f.kind in (ScalarKind.I8, ScalarKind.I16, ScalarKind.I32):
                reader = "le_int" if (is_multibyte and eff_endian == Endian.LE) else "int"
            else:
                reader = "le_uint" if (is_multibyte and eff_endian == Endian.LE) else "uint"
            lines.append(f"{indent}local {capture_var} = buffer(off, {sz}):{reader}()")
        lines.append(f"{indent}off = off + {sz}")
    elif f.kind == ScalarKind.STRZ:
        lines.append(f"{indent}if off >= {bound_expr} then return off end")
        lines.append(f"{indent}local strz_len_{f.id} = buffer(off, {bound_expr} - off):strsize()")
        lines.append(f"{indent}subtree:add({var_name}, buffer(off, strz_len_{f.id}))")
        lines.append(f"{indent}off = off + strz_len_{f.id}")
    else:
        # BYTES or STR
        fixed_sz = f.fixed_byte_size()
        if f.size == "eos":
            lines.append(f"{indent}local rem_{f.id} = {bound_expr} - off")
            lines.append(f"{indent}if rem_{f.id} > 0 then")
            lines.append(f"{indent}    subtree:add({var_name}, buffer(off, rem_{f.id}))")
            lines.append(f"{indent}    off = off + rem_{f.id}")
            lines.append(f"{indent}end")
        elif fixed_sz is not None:
            if fixed_sz > 0:
                lines.append(f"{indent}if off + {fixed_sz} > {bound_expr} then return off end")
                lines.append(f"{indent}subtree:add({var_name}, buffer(off, {fixed_sz}))")
                lines.append(f"{indent}off = off + {fixed_sz}")
        elif isinstance(f.size, str):
            len_var = f"val_{f.size}"
            lines.append(
                f"{indent}if {len_var} < 0 or off + {len_var} > {bound_expr} then return off end"
            )
            lines.append(f"{indent}if {len_var} > 0 then")
            lines.append(f"{indent}    subtree:add({var_name}, buffer(off, {len_var}))")
            lines.append(f"{indent}    off = off + {len_var}")
            lines.append(f"{indent}end")
        else:
            lines.append(f"{indent}local rem_{f.id} = {bound_expr} - off")
            lines.append(f"{indent}if rem_{f.id} > 0 then")
            lines.append(f"{indent}    subtree:add({var_name}, buffer(off, rem_{f.id}))")
            lines.append(f"{indent}    off = off + rem_{f.id}")
            lines.append(f"{indent}end")


def generate_wireshark_lua(spec: WireSpec) -> str:
    validate_spec(spec)
    pid = spec.id
    title = spec.title or pid
    esc_title = _lua_escape(title)
    safe_comment_title = _lua_comment_sanitize(title)

    lines: list[str] = [
        f"-- Generated by wirespec for {safe_comment_title}",
        f'local p_{pid} = Proto("{pid}", "{esc_title}")',
        "",
    ]

    for ename, mapping in spec.enums.items():
        lines.append(f"local enum_{ename} = {{")
        for k in sorted(mapping):
            lines.append(f'    [0x{k:02x}] = "{_lua_escape(mapping[k].upper())}",')
        lines.append("}")
        lines.append("")

    var_names = lua_field_var_names(spec)
    field_vars: list[str] = []
    for hf in spec.header_fields:
        evar = f"enum_{hf.enum_name}" if hf.enum_name and hf.enum_name in spec.enums else None
        vname, decl = _protofield_decl(pid, "header", hf, evar, var_names[("header", hf.id)])
        field_vars.append(vname)
        lines.append(decl)

    for msg in spec.messages:
        for mf in msg.fields:
            evar = f"enum_{mf.enum_name}" if mf.enum_name and mf.enum_name in spec.enums else None
            vname, decl = _protofield_decl(pid, msg.name, mf, evar, var_names[(msg.name, mf.id)])
            field_vars.append(vname)
            lines.append(decl)

    for tf in spec.trailer_fields:
        evar = f"enum_{tf.enum_name}" if tf.enum_name and tf.enum_name in spec.enums else None
        vname, decl = _protofield_decl(pid, "trailer", tf, evar, var_names[("trailer", tf.id)])
        field_vars.append(vname)
        lines.append(decl)

    lines.append("")
    lines.append(f"p_{pid}.fields = {{")
    for vname in field_vars:
        lines.append(f"    {vname},")
    lines.append("}")
    lines.append("")

    min_header_bytes = sum(hf.fixed_byte_size() or 0 for hf in spec.header_fields)
    trailer_bytes = sum(tf.fixed_byte_size() or 0 for tf in spec.trailer_fields)

    opcode_field = next((hf for hf in spec.header_fields if hf.role == "opcode"), None)
    opcode_enum_name = (
        opcode_field.enum_name if opcode_field and opcode_field.enum_name in spec.enums else None
    )

    lines.append(f"local function dissect_{pid}_pdu(buffer, pinfo, tree)")
    lines.append("    local buf_len = buffer:len()")
    lines.append(f"    if buf_len < {min_header_bytes + trailer_bytes} then return 0 end")
    lines.append(f'    pinfo.cols.protocol = "{pid.upper()}"')
    lines.append(f'    local subtree = tree:add(p_{pid}, buffer(), "{esc_title}")')
    lines.append("    local off = 0")
    lines.append(f"    local payload_end = buf_len - {trailer_bytes}")

    # Collect field names referenced as sizes in header, messages, or trailers
    referenced_sizes: set[str] = set()
    for f in spec.header_fields:
        if isinstance(f.size, str) and f.size != "eos":
            referenced_sizes.add(f.size)
    for msg in spec.messages:
        for mf in msg.fields:
            if isinstance(mf.size, str) and mf.size != "eos":
                referenced_sizes.add(mf.size)
    for tf in spec.trailer_fields:
        if isinstance(tf.size, str) and tf.size != "eos":
            referenced_sizes.add(tf.size)

    for hf in spec.header_fields:
        cap: str | None = None
        if hf.role == "opcode":
            cap = "opcode_val"
        elif hf.id in referenced_sizes:
            cap = f"val_{hf.id}"
        _emit_field_parse(
            lines,
            "    ",
            "header",
            hf,
            spec.endian,
            "payload_end",
            cap,
            var_names[("header", hf.id)],
        )
        if hf.role == "opcode" and hf.id in referenced_sizes:
            lines.append(f"    local val_{hf.id} = opcode_val")

    if opcode_field is not None:
        if opcode_enum_name:
            lines.append(
                f'    local op_label = enum_{opcode_enum_name}[opcode_val] or string.format("0x%02x", opcode_val)'
            )
        else:
            lines.append('    local op_label = string.format("0x%02x", opcode_val)')
        lines.append(f'    pinfo.cols.info = "{pid.upper()} " .. op_label')

    if spec.messages and opcode_field is not None:
        for idx, msg in enumerate(spec.messages):
            kw = "if" if idx == 0 else "elseif"
            lines.append(f"    {kw} opcode_val == 0x{msg.opcode:02x} then")
            msg_refs = {
                mf.size for mf in msg.fields if isinstance(mf.size, str) and mf.size != "eos"
            }
            for mf in msg.fields:
                cap = f"val_{mf.id}" if mf.id in msg_refs else None
                _emit_field_parse(
                    lines,
                    "        ",
                    msg.name,
                    mf,
                    spec.endian,
                    "payload_end",
                    cap,
                    var_names[(msg.name, mf.id)],
                )
        lines.append("    end")

    if spec.trailer_fields:
        lines.append("    off = payload_end")
        trl_refs = {
            tf.size for tf in spec.trailer_fields if isinstance(tf.size, str) and tf.size != "eos"
        }
        for tf in spec.trailer_fields:
            cap = f"val_{tf.id}" if tf.id in trl_refs else None
            _emit_field_parse(
                lines,
                "    ",
                "trailer",
                tf,
                spec.endian,
                "buf_len",
                cap,
                var_names[("trailer", tf.id)],
            )

    lines.append("    return off")
    lines.append("end")
    lines.append("")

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
        if len_sz == 8:
            len_reader = "le_uint64():tonumber" if len_eff == Endian.LE else "uint64():tonumber"
        else:
            len_reader = "le_uint" if len_eff == Endian.LE else "uint"

        min_hdr_len = len_off + len_sz
        min_pdu_len = max(min_hdr_len, min_header_bytes + trailer_bytes)
        bias = len_field.length_bias
        if bias > 0:
            pdu_expr = f"raw_len + {bias}"
        elif bias < 0:
            pdu_expr = f"raw_len - {-bias}"
        else:
            pdu_expr = "raw_len"

        lines.append(f"local function get_{pid}_pdu_len(buffer, pinfo, offset)")
        lines.append(f"    local raw_len = buffer(offset + {len_off}, {len_sz}):{len_reader}()")
        lines.append(f"    local pdu_len = {pdu_expr}")
        lines.append(f"    if pdu_len < {min_pdu_len} then return 0 end")
        lines.append("    return pdu_len")
        lines.append("end")
        lines.append("")
        lines.append(f"function p_{pid}.dissector(buffer, pinfo, tree)")
        lines.append("    if buffer:len() == 0 then return end")
        lines.append(
            f"    dissect_tcp_pdus(buffer, pinfo, tree, {min_hdr_len}, get_{pid}_pdu_len, dissect_{pid}_pdu)"
        )
        lines.append("end")
    else:
        lines.append(f"function p_{pid}.dissector(buffer, pinfo, tree)")
        lines.append("    if buffer:len() == 0 then return end")
        lines.append(f"    return dissect_{pid}_pdu(buffer, pinfo, tree)")
        lines.append("end")

    lines.append("")
    lines.append(f'DissectorTable.get("{spec.transport}.port"):add({spec.default_port}, p_{pid})')
    lines.append("")
    return "\n".join(lines)
