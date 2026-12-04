from __future__ import annotations

import re
from typing import Any

from wirespec.errors import KsySchemaError
from wirespec.models import (
    MAX_CONTENTS_BYTES,
    MAX_SPEC_TEXT_BYTES,
    Endian,
    FieldSpec,
    MessageSpec,
    ScalarKind,
    WireSpec,
    is_valid_ident,
    sanitize_ident,
    validate_spec,
)

# Nesting caps: a .ksy schema nests a handful of levels (meta/seq/types);
# flow collections like [[[[...]]]] or thousand-deep indentation are a
# stack-exhaustion attempt against the recursive-descent parser.
MAX_YAML_DEPTH = 64
MAX_YAML_LINES = 500_000

_INT_RE = re.compile(r"-?(?:0[xX][0-9a-fA-F]+|0[oO][0-7]+|0[bB][01]+|[0-9]+)")
_EXPLICIT_ENDIAN_RE = re.compile(r"(u1|u2|u4|u8|s1|s2|s4|f4|f8)(le|be)?")

_AUTO_LENGTH_NAMES = frozenset({"len", "length", "payload_len", "body_len", "frame_len", "pkt_len"})
_AUTO_OPCODE_NAMES = frozenset({"opcode", "op", "msg_type", "cmd"})
_AUTO_SEQ_NAMES = frozenset({"seq", "seq_num", "sequence"})
_AUTO_CRC_NAMES = frozenset({"crc", "crc32", "checksum", "checksum_crc32"})
_AUTO_ROLE_NAMES = _AUTO_LENGTH_NAMES | _AUTO_OPCODE_NAMES | _AUTO_SEQ_NAMES | _AUTO_CRC_NAMES


def _parse_int(s: str, line_no: int = 0) -> int:
    sign = -1 if s.startswith("-") else 1
    body = s[1:] if s.startswith("-") else s
    # Reject absurd magnitudes before conversion: no legitimate .ksy
    # integer (port, opcode, size, bias) needs more than 64 bits, and
    # thousand-digit literals are a conversion-cost / error-message
    # amplification vector. The literal is truncated in the message.
    digits = body[2:] if body[:2].lower() in ("0x", "0o", "0b") else body
    if len(digits.lstrip("0")) > 20:
        loc = f"Line {line_no}: " if line_no else ""
        raise KsySchemaError(f"{loc}Integer literal {s[:32]!r}... exceeds 64-bit range")
    try:
        if body.startswith(("0x", "0X")):
            return sign * int(body[2:], 16)
        if body.startswith(("0o", "0O")):
            return sign * int(body[2:], 8)
        if body.startswith(("0b", "0B")):
            return sign * int(body[2:], 2)
        return int(s, 10)
    except ValueError as exc:
        loc = f"Line {line_no}: " if line_no else ""
        raise KsySchemaError(f"{loc}Invalid integer literal {s[:64]!r}") from exc


def _require_int(val: Any, context: str) -> int:
    if isinstance(val, bool):
        raise KsySchemaError(f"Expected integer for {context}, got boolean {val!r}")
    if isinstance(val, int):
        return val
    if isinstance(val, str) and _INT_RE.fullmatch(val.strip()):
        return _parse_int(val.strip())
    raise KsySchemaError(f"Expected integer for {context}, got {val!r}")


def _yaml_escape_double_quoted(text: str) -> str:
    # Escape control characters (incl. ESC) as \xNN so a hostile title
    # cannot smuggle terminal escape sequences into a dumped .ksy file.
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


def _unescape_double_quoted(inner: str) -> str:
    out: list[str] = []
    i = 0
    n = len(inner)
    while i < n:
        ch = inner[i]
        if ch == "\\" and i + 1 < n:
            nxt = inner[i + 1]
            if nxt == "\\":
                out.append("\\")
            elif nxt == '"':
                out.append('"')
            elif nxt == "n":
                out.append("\n")
            elif nxt == "r":
                out.append("\r")
            elif nxt == "t":
                out.append("\t")
            elif nxt == "x" and i + 4 <= n:
                hex_part = inner[i + 2 : i + 4]
                try:
                    out.append(chr(int(hex_part, 16)))
                    i += 4
                    continue
                except ValueError:
                    out.append("\\")
                    out.append(nxt)
            else:
                out.append("\\")
                out.append(nxt)
            i += 2
        else:
            out.append(ch)
            i += 1
    return "".join(out)


def _strip_comment(line: str) -> str:
    in_single = False
    in_double = False
    escaped = False
    for idx, ch in enumerate(line):
        if escaped:
            escaped = False
            continue
        if ch == "\\" and in_double:
            escaped = True
            continue
        if ch == "'" and not in_double:
            in_single = not in_single
        elif ch == '"' and not in_single:
            in_double = not in_double
        elif ch == "#" and not in_single and not in_double:
            return line[:idx]
    return line


def _split_top_level(text: str, sep: str = ",") -> list[str]:
    parts: list[str] = []
    buf: list[str] = []
    depth_sq = 0
    depth_br = 0
    in_single = False
    in_double = False
    escaped = False
    for ch in text:
        if escaped:
            buf.append(ch)
            escaped = False
            continue
        if ch == "\\" and in_double:
            buf.append(ch)
            escaped = True
            continue
        if ch == "'" and not in_double:
            in_single = not in_single
            buf.append(ch)
        elif ch == '"' and not in_single:
            in_double = not in_double
            buf.append(ch)
        elif not in_single and not in_double:
            if ch == "[":
                depth_sq += 1
            elif ch == "]":
                depth_sq -= 1
            elif ch == "{":
                depth_br += 1
            elif ch == "}":
                depth_br -= 1
            if ch == sep and depth_sq == 0 and depth_br == 0:
                parts.append("".join(buf).strip())
                buf.clear()
                continue
            buf.append(ch)
        else:
            buf.append(ch)
    tail = "".join(buf).strip()
    if tail:
        parts.append(tail)
    return parts


def _find_colon(text: str) -> int:
    in_single = False
    in_double = False
    depth_sq = 0
    depth_br = 0
    escaped = False
    for idx, ch in enumerate(text):
        if escaped:
            escaped = False
            continue
        if ch == "\\" and in_double:
            escaped = True
            continue
        if ch == "'" and not in_double:
            in_single = not in_single
        elif ch == '"' and not in_single:
            in_double = not in_double
        elif not in_single and not in_double:
            if ch == "[":
                depth_sq += 1
            elif ch == "]":
                depth_sq -= 1
            elif ch == "{":
                depth_br += 1
            elif ch == "}":
                depth_br -= 1
            elif ch == ":" and depth_sq == 0 and depth_br == 0:
                if idx + 1 == len(text) or text[idx + 1] == " ":
                    return idx
    return -1


def _parse_scalar(raw: str, line_no: int = 0, depth: int = 0) -> Any:
    if depth > MAX_YAML_DEPTH:
        raise KsySchemaError(
            f"Line {line_no}: flow collection nesting exceeds the {MAX_YAML_DEPTH}-level cap"
        )
    s = raw.strip()
    if not s:
        return ""
    if (s.startswith('"') and s.endswith('"') and len(s) >= 2) or (
        s.startswith("'") and s.endswith("'") and len(s) >= 2
    ):
        inner = s[1:-1]
        if s.startswith('"'):
            inner = _unescape_double_quoted(inner)
        else:
            inner = inner.replace("''", "'")
        return inner
    if s.startswith("[") and s.endswith("]"):
        inner = s[1:-1].strip()
        if not inner:
            return []
        return [_parse_scalar(item, line_no, depth + 1) for item in _split_top_level(inner)]
    if s.startswith("{") and s.endswith("}"):
        inner = s[1:-1].strip()
        if not inner:
            return {}
        out: dict[Any, Any] = {}
        for pair in _split_top_level(inner):
            c_idx = _find_colon(pair)
            if c_idx == -1:
                raise KsySchemaError(
                    f"Line {line_no}: expected 'key: value' in inline map {pair!r}"
                )
            k_raw = pair[:c_idx].strip()
            v_raw = pair[c_idx + 1 :].strip()
            k = _parse_key(k_raw, line_no)
            if k in out:
                raise KsySchemaError(f"Line {line_no}: duplicate key {k!r} in inline map")
            out[k] = _parse_scalar(v_raw, line_no, depth + 1)
        return out
    low = s.lower()
    if low == "true":
        return True
    if low == "false":
        return False
    if low in ("null", "~"):
        return None
    if _INT_RE.fullmatch(s):
        return _parse_int(s, line_no)
    return s


def _parse_key(raw: str, line_no: int) -> Any:
    val = _parse_scalar(raw, line_no)
    if isinstance(val, (list, dict)):
        raise KsySchemaError(f"Line {line_no}: unsupported complex key {raw!r}")
    return val


def parse_yaml_subset(text: str) -> dict[str, Any]:
    if len(text) > MAX_SPEC_TEXT_BYTES:
        raise KsySchemaError(
            f".ksy document is {len(text)} chars, over the {MAX_SPEC_TEXT_BYTES}-char cap"
        )
    if text.count("\n") > MAX_YAML_LINES:
        raise KsySchemaError(f".ksy document exceeds the {MAX_YAML_LINES}-line cap")
    tokens: list[tuple[int, str, int]] = []
    for line_no, raw_line in enumerate(text.splitlines(), start=1):
        stripped_no_comment = _strip_comment(raw_line).rstrip()
        if not stripped_no_comment.strip():
            continue
        leading = len(stripped_no_comment) - len(stripped_no_comment.lstrip(" \t"))
        prefix = stripped_no_comment[:leading]
        if "\t" in prefix:
            raise KsySchemaError(f"Line {line_no}: tabs are not allowed in YAML indentation")
        tokens.append((leading, stripped_no_comment.strip(), line_no))

    if not tokens:
        return {}

    def parse_block(idx: int, expected_indent: int, depth: int = 0) -> tuple[Any, int]:
        if depth > MAX_YAML_DEPTH:
            line_no = tokens[idx][2] if idx < len(tokens) else 0
            raise KsySchemaError(
                f"Line {line_no}: block nesting exceeds the {MAX_YAML_DEPTH}-level cap"
            )
        if idx >= len(tokens):
            return {}, idx
        indent, content, line_no = tokens[idx]
        if content.startswith("- ") or content == "-":
            return parse_list(idx, indent, depth)
        return parse_dict(idx, indent, depth)

    def parse_list(idx: int, list_indent: int, depth: int = 0) -> tuple[list[Any], int]:
        items: list[Any] = []
        while idx < len(tokens):
            indent, content, line_no = tokens[idx]
            if indent < list_indent:
                break
            if indent > list_indent:
                raise KsySchemaError(
                    f"Line {line_no}: unexpected indentation {indent} in list (expected {list_indent})"
                )
            if not (content.startswith("- ") or content == "-"):
                break

            rest = content[1:].strip() if content == "-" else content[2:].strip()
            idx += 1

            if not rest:
                if idx < len(tokens) and tokens[idx][0] > list_indent:
                    child, idx = parse_block(idx, tokens[idx][0], depth + 1)
                    items.append(child)
                else:
                    items.append(None)
                continue

            c_idx = _find_colon(rest)
            if c_idx != -1:
                k = _parse_key(rest[:c_idx].strip(), line_no)
                v_str = rest[c_idx + 1 :].strip()
                item_dict: dict[Any, Any] = {}
                cont_indent = list_indent + 2
                if v_str:
                    item_dict[k] = _parse_scalar(v_str, line_no)
                elif idx < len(tokens) and tokens[idx][0] > cont_indent:
                    child, idx = parse_block(idx, tokens[idx][0], depth + 1)
                    item_dict[k] = child
                elif idx < len(tokens) and tokens[idx][0] == cont_indent:
                    # Could be nested block only if next line is list, else empty value
                    if tokens[idx][1].startswith("- ") or tokens[idx][1] == "-":
                        child, idx = parse_block(idx, tokens[idx][0], depth + 1)
                        item_dict[k] = child
                    else:
                        item_dict[k] = None
                else:
                    item_dict[k] = None

                # Parse continuation keys at indent >= list_indent + 2
                if idx < len(tokens) and tokens[idx][0] > list_indent:
                    key_indent = tokens[idx][0]
                    if key_indent != cont_indent:
                        raise KsySchemaError(
                            f"Line {tokens[idx][2]}: expected continuation indent {cont_indent}, got {key_indent}"
                        )
                    more, idx = parse_dict(idx, key_indent, depth)
                    for mk in more:
                        if mk in item_dict:
                            raise KsySchemaError(
                                f"Line {line_no}: duplicate key {mk!r} in sequence item"
                            )
                    item_dict.update(more)
                items.append(item_dict)
            else:
                items.append(_parse_scalar(rest, line_no))
        return items, idx

    def parse_dict(idx: int, dict_indent: int, depth: int = 0) -> tuple[dict[Any, Any], int]:
        mapping: dict[Any, Any] = {}
        while idx < len(tokens):
            indent, content, line_no = tokens[idx]
            if indent < dict_indent:
                break
            if indent > dict_indent:
                raise KsySchemaError(
                    f"Line {line_no}: unexpected indentation {indent} in mapping (expected {dict_indent})"
                )
            if content.startswith("- ") or content == "-":
                break
            c_idx = _find_colon(content)
            if c_idx == -1:
                raise KsySchemaError(f"Line {line_no}: expected 'key: value', got {content[:64]!r}")
            k = _parse_key(content[:c_idx].strip(), line_no)
            if k in mapping:
                raise KsySchemaError(f"Line {line_no}: duplicate key {k!r} in mapping")
            v_str = content[c_idx + 1 :].strip()
            idx += 1
            if v_str:
                mapping[k] = _parse_scalar(v_str, line_no)
            elif idx < len(tokens) and tokens[idx][0] > dict_indent:
                child, idx = parse_block(idx, tokens[idx][0], depth + 1)
                mapping[k] = child
            elif (
                idx < len(tokens)
                and tokens[idx][0] == dict_indent
                and (tokens[idx][1].startswith("- ") or tokens[idx][1] == "-")
            ):
                # YAML allows sequence at same indent as parent mapping key
                child, idx = parse_list(idx, dict_indent, depth + 1)
                mapping[k] = child
            else:
                mapping[k] = None
        return mapping, idx

    root_indent = tokens[0][0]
    if tokens[0][1].startswith("- ") or tokens[0][1] == "-":
        raise KsySchemaError("Line 1: root of .ksy document must be a mapping")
    parsed, next_idx = parse_dict(0, root_indent)
    if next_idx != len(tokens):
        raise KsySchemaError(f"Line {tokens[next_idx][2]}: trailing unparsed YAML content")
    return parsed


def _parse_field_item(
    item: dict[str, Any],
    default_role_hint: str | None = None,
    *,
    allow_role_inference: bool = True,
) -> FieldSpec:
    if "id" not in item or not isinstance(item["id"], str) or not item["id"]:
        raise KsySchemaError(f"Sequence field missing valid string 'id': {item!r}")
    fid = item["id"]
    raw_type = item.get("type")
    contents_raw = item.get("contents")
    size_raw = item.get("size")
    size_eos = item.get("size-eos")
    if size_eos is not None and not isinstance(size_eos, bool):
        raise KsySchemaError(f"Field {fid!r} size-eos must be boolean, got {size_eos!r}")
    if size_eos is True:
        size_val: int | str | None = "eos"
    elif size_raw is not None:
        if isinstance(size_raw, bool) or isinstance(size_raw, (list, dict)):
            raise KsySchemaError(f"Invalid size {size_raw!r} on field {fid!r}")
        size_val = size_raw if isinstance(size_raw, int) else str(size_raw)
    else:
        size_val = None

    contents: list[int] | None = None
    if contents_raw is not None:
        if isinstance(contents_raw, list):
            contents = []
            for elem in contents_raw:
                if isinstance(elem, bool):
                    raise KsySchemaError(
                        f"Unsupported boolean element {elem!r} in contents for field {fid!r}"
                    )
                if isinstance(elem, int):
                    if not (0 <= elem <= 255):
                        raise KsySchemaError(
                            f"Byte value {elem} out of range 0..255 in contents for field {fid!r}"
                        )
                    contents.append(elem)
                elif isinstance(elem, str):
                    contents.extend(elem.encode("utf-8"))
                else:
                    raise KsySchemaError(f"Unsupported contents element {elem!r} for field {fid!r}")
        elif isinstance(contents_raw, str):
            contents = list(contents_raw.encode("utf-8"))
        else:
            raise KsySchemaError(f"Unsupported contents for field {fid!r}: {contents_raw!r}")
        if len(contents) > MAX_CONTENTS_BYTES:
            raise KsySchemaError(
                f"Field {fid!r} contents is {len(contents)} bytes, "
                f"over the {MAX_CONTENTS_BYTES}-byte cap"
            )

    endian: Endian | None = None
    kind: ScalarKind
    if raw_type is None:
        if contents is not None:
            kind = ScalarKind.BYTES
            if size_val is None:
                size_val = len(contents)
        elif size_val is not None:
            kind = ScalarKind.BYTES
        else:
            raise KsySchemaError(f"Field {fid!r} missing 'type', 'size', or 'contents'")
    elif isinstance(raw_type, str):
        m = _EXPLICIT_ENDIAN_RE.fullmatch(raw_type)
        if m:
            base_t, end_s = m.group(1), m.group(2)
            kind = ScalarKind(base_t)
            if end_s:
                endian = Endian(end_s)
        elif raw_type == "str":
            kind = ScalarKind.STR
        elif raw_type == "strz":
            kind = ScalarKind.STRZ
        elif raw_type == "bytes":
            kind = ScalarKind.BYTES
        else:
            raise KsySchemaError(f"Unsupported Kaitai scalar type {raw_type!r} in field {fid!r}")
    else:
        raise KsySchemaError(f"Expected scalar type string for field {fid!r}, got {raw_type!r}")

    raw_enum = item.get("enum")
    if raw_enum is not None and not isinstance(raw_enum, str):
        raise KsySchemaError(f"Field {fid!r} enum must be a string, got {raw_enum!r}")
    enum_name = raw_enum if raw_enum else None

    explicit_role = item.get("ks-role") if "ks-role" in item else item.get("x-wirespec-role")
    if explicit_role is not None:
        if not isinstance(explicit_role, str):
            raise KsySchemaError(f"Field {fid!r} ks-role must be a string, got {explicit_role!r}")
        role = explicit_role
    elif default_role_hint:
        role = default_role_hint
    elif not allow_role_inference:
        role = "normal"
    elif contents is not None:
        role = "magic"
    elif fid in _AUTO_LENGTH_NAMES:
        role = "length"
    elif fid in _AUTO_OPCODE_NAMES:
        role = "opcode"
    elif fid in _AUTO_SEQ_NAMES:
        role = "seq"
    elif fid in _AUTO_CRC_NAMES:
        role = "crc32"
    else:
        role = "normal"

    if "ks-length-bias" in item:
        bias_raw = item["ks-length-bias"]
    elif "x-wirespec-length-bias" in item:
        bias_raw = item["x-wirespec-length-bias"]
    else:
        bias_raw = 0
    length_bias = _require_int(bias_raw, f"field {fid!r} ks-length-bias")

    return FieldSpec(
        id=fid,
        kind=kind,
        endian=endian,
        size=size_val,
        contents=contents,
        enum_name=enum_name,
        role=role,  # type: ignore[arg-type]
        length_bias=length_bias,
    )


def _resolve_case_key(k: Any, enums: dict[str, dict[int, str]]) -> int:
    if isinstance(k, bool):
        raise KsySchemaError(f"Invalid boolean switch-on case key {k!r}")
    if isinstance(k, int):
        return k
    if isinstance(k, str):
        s = k.strip()
        if "::" in s:
            enum_ref, entry_ref = s.split("::", 1)
            mapping = enums.get(enum_ref)
            if mapping is None:
                raise KsySchemaError(f"Unknown enum {enum_ref!r} in switch-on case {k!r}")
            for val, name in mapping.items():
                if name == entry_ref:
                    return val
            raise KsySchemaError(
                f"Unknown enum entry {entry_ref!r} in enum {enum_ref!r} for switch-on case {k!r}"
            )
        if _INT_RE.fullmatch(s):
            return _parse_int(s)
    raise KsySchemaError(f"Invalid switch-on case key {k!r}")


def load_ksy(text: str) -> WireSpec:
    doc = parse_yaml_subset(text)
    meta = doc.get("meta")
    if not isinstance(meta, dict) or "id" not in meta:
        raise KsySchemaError("Kaitai .ksy schema must define meta.id")

    raw_id = meta.get("id")
    if not isinstance(raw_id, str) or not raw_id.strip():
        raise KsySchemaError(f"meta.id must be a non-empty string, got {raw_id!r}")
    proto_id = raw_id if is_valid_ident(raw_id) else sanitize_ident(raw_id)

    raw_title = meta.get("title")
    if raw_title is None:
        title = ""
    elif isinstance(raw_title, (dict, list)):
        raise KsySchemaError(f"meta.title must be a scalar string, got {raw_title!r}")
    else:
        title = str(raw_title)

    raw_endian = meta.get("endian", "le")
    if not isinstance(raw_endian, str) or raw_endian.lower() not in ("le", "be"):
        raise KsySchemaError(f"meta.endian must be 'le' or 'be', got {raw_endian!r}")
    endian = Endian(raw_endian.lower())

    if "ks-port" in meta:
        raw_port = meta["ks-port"]
    elif "x-wirespec-port" in meta:
        raw_port = meta["x-wirespec-port"]
    else:
        raw_port = 27015
    port = _require_int(raw_port, "meta.ks-port")

    raw_enums = doc.get("enums")
    if raw_enums is None:
        raw_enums = {}
    if not isinstance(raw_enums, dict):
        raise KsySchemaError("'enums' must be a mapping")
    enums: dict[str, dict[int, str]] = {}
    for ename, mapping in raw_enums.items():
        if not isinstance(ename, str):
            raise KsySchemaError(f"Enum name must be a string, got {ename!r}")
        if not isinstance(mapping, dict):
            raise KsySchemaError(f"Enum {ename!r} must be a mapping")
        parsed_map: dict[int, str] = {}
        for k, v in mapping.items():
            ik = _require_int(k, f"enum {ename!r} key")
            if not isinstance(v, str):
                raise KsySchemaError(
                    f"Enum {ename!r} entry for key {k!r} must be a string identifier, got {v!r}"
                )
            parsed_map[ik] = v
        enums[ename] = parsed_map

    seq = doc.get("seq", [])
    if not isinstance(seq, list) or not seq:
        raise KsySchemaError("Kaitai .ksy schema must contain a non-empty 'seq' list")

    raw_types = doc.get("types")
    if raw_types is None:
        raw_types = {}
    if not isinstance(raw_types, dict):
        raise KsySchemaError("'types' must be a mapping")

    header_fields: list[FieldSpec] = []
    trailer_fields: list[FieldSpec] = []
    switch_on_field: str | None = None
    cases_map: dict[int, str] = {}
    seen_body = False

    for entry in seq:
        if not isinstance(entry, dict):
            raise KsySchemaError(f"Each seq entry must be a mapping, got {entry!r}")
        tval = entry.get("type")
        if isinstance(tval, dict) and "switch-on" in tval:
            if seen_body:
                raise KsySchemaError("Multiple switch-on body dispatch fields are not supported")
            seen_body = True
            raw_sw = tval["switch-on"]
            if not isinstance(raw_sw, str) or not raw_sw:
                raise KsySchemaError(f"switch-on must be a field name string, got {raw_sw!r}")
            switch_on_field = raw_sw
            raw_cases = tval.get("cases")
            if raw_cases is None:
                raw_cases = {}
            if not isinstance(raw_cases, dict):
                raise KsySchemaError("switch-on 'cases' must be a mapping")
            for k, type_name in raw_cases.items():
                op_val = _resolve_case_key(k, enums)
                if not isinstance(type_name, str) or not type_name:
                    raise KsySchemaError(
                        f"switch-on case {k!r} must map to a type name string, got {type_name!r}"
                    )
                if op_val in cases_map:
                    raise KsySchemaError(f"Duplicate switch-on case opcode {op_val}")
                cases_map[op_val] = type_name
            continue

        fspec = _parse_field_item(entry, allow_role_inference=True)
        section = entry.get("ks-section")
        if seen_body or section == "trailer":
            trailer_fields.append(fspec)
        else:
            header_fields.append(fspec)

    if switch_on_field:
        for hf in header_fields:
            if hf.id == switch_on_field and hf.role == "normal":
                hf.role = "opcode"

    messages: list[MessageSpec] = []
    for op_val, type_name in cases_map.items():
        type_def = raw_types.get(type_name)
        if not isinstance(type_def, dict):
            raise KsySchemaError(f"Case type {type_name!r} for opcode {op_val} not found in types")
        sub_seq = type_def.get("seq", [])
        if sub_seq is None:
            sub_seq = []
        if not isinstance(sub_seq, list):
            raise KsySchemaError(f"types.{type_name}.seq must be a list")
        msg_fields: list[FieldSpec] = []
        for sub_item in sub_seq:
            if not isinstance(sub_item, dict):
                raise KsySchemaError(
                    f"Each entry in types.{type_name}.seq must be a mapping, got {sub_item!r}"
                )
            msg_fields.append(_parse_field_item(sub_item, allow_role_inference=False))
        raw_dir = type_def.get("ks-direction", type_def.get("x-wirespec-direction", "both"))
        if not isinstance(raw_dir, str) or raw_dir not in ("c2s", "s2c", "both"):
            raise KsySchemaError(
                f"types.{type_name}.ks-direction must be 'c2s', 's2c', or 'both', got {raw_dir!r}"
            )
        messages.append(
            MessageSpec(
                opcode=op_val,
                name=type_name,
                fields=msg_fields,
                direction=raw_dir,  # type: ignore[arg-type]
            )
        )

    has_length_field = any(f.role == "length" for f in header_fields)
    raw_transport = (
        meta["ks-transport"] if "ks-transport" in meta else meta.get("x-wirespec-transport")
    )
    if raw_transport is not None:
        if not isinstance(raw_transport, str):
            raise KsySchemaError(f"ks-transport must be 'tcp' or 'udp', got {raw_transport!r}")
        transport = raw_transport.lower()
    else:
        transport = "tcp" if has_length_field else "udp"
    if transport not in ("tcp", "udp"):
        raise KsySchemaError(f"ks-transport must be 'tcp' or 'udp', got {transport!r}")

    raw_framing = meta.get("ks-framing")
    if raw_framing is not None:
        if not isinstance(raw_framing, str):
            raise KsySchemaError(
                f"ks-framing must be 'length_prefix' or 'datagram', got {raw_framing!r}"
            )
        framing = raw_framing
    else:
        framing = "length_prefix" if (transport == "tcp" and has_length_field) else "datagram"
    if framing not in ("length_prefix", "datagram"):
        raise KsySchemaError(f"ks-framing must be 'length_prefix' or 'datagram', got {framing!r}")

    spec = WireSpec(
        id=proto_id,
        title=title,
        transport=transport,  # type: ignore[arg-type]
        default_port=port,
        endian=endian,
        framing=framing,  # type: ignore[arg-type]
        header_fields=header_fields,
        trailer_fields=trailer_fields,
        enums=enums,
        messages=messages,
    )
    validate_spec(spec)
    return spec


def _format_ksy_field(
    f: FieldSpec,
    indent: str = "  ",
    *,
    is_top_level: bool = False,
    section: str | None = None,
) -> list[str]:
    lines: list[str] = [f"{indent}- id: {f.id}"]
    cont = f"{indent}  "
    if f.contents is not None:
        hex_list = ", ".join(f"0x{b:02x}" for b in f.contents)
        lines.append(f"{cont}contents: [{hex_list}]")
        if f.kind != ScalarKind.BYTES:
            t_str = f.kind.value + (f.endian.value if f.endian else "")
            lines.append(f"{cont}type: {t_str}")
        elif f.size is not None and f.size != len(f.contents):
            lines.append(f"{cont}size: {f.size}")
    elif f.kind == ScalarKind.BYTES:
        if f.size == "eos":
            lines.append(f"{cont}size-eos: true")
        elif f.size is not None:
            lines.append(f"{cont}size: {f.size}")
        else:
            lines.append(f"{cont}type: bytes")
    elif f.kind == ScalarKind.STR:
        lines.append(f"{cont}type: str")
        lines.append(f"{cont}encoding: UTF-8")
        if f.size == "eos":
            lines.append(f"{cont}size-eos: true")
        elif f.size is not None:
            lines.append(f"{cont}size: {f.size}")
    elif f.kind == ScalarKind.STRZ:
        lines.append(f"{cont}type: strz")
        lines.append(f"{cont}encoding: UTF-8")
    else:
        t_str = f.kind.value
        if f.endian is not None:
            t_str += f.endian.value
        lines.append(f"{cont}type: {t_str}")

    if f.enum_name:
        lines.append(f"{cont}enum: {f.enum_name}")
    if f.role != "normal":
        lines.append(f"{cont}ks-role: {f.role}")
    elif is_top_level and (f.contents is not None or f.id in _AUTO_ROLE_NAMES):
        lines.append(f"{cont}ks-role: normal")
    if f.role == "length" and f.length_bias != 0:
        lines.append(f"{cont}ks-length-bias: {f.length_bias}")
    if section is not None:
        lines.append(f"{cont}ks-section: {section}")
    return lines


def dump_ksy(spec: WireSpec) -> str:
    validate_spec(spec)
    lines: list[str] = [
        "meta:",
        f"  id: {spec.id}",
    ]
    if spec.title:
        escaped_title = _yaml_escape_double_quoted(spec.title)
        lines.append(f'  title: "{escaped_title}"')
    lines.extend(
        [
            f"  endian: {spec.endian.value}",
            f"  ks-port: {spec.default_port}",
            f"  ks-transport: {spec.transport}",
            f"  ks-framing: {spec.framing}",
        ]
    )

    if spec.enums:
        lines.append("enums:")
        for ename, mapping in spec.enums.items():
            lines.append(f"  {ename}:")
            for k in sorted(mapping):
                val = mapping[k]
                if val.lower() in ("true", "false", "null", "~") or _INT_RE.fullmatch(val):
                    lines.append(f'    0x{k:02x}: "{_yaml_escape_double_quoted(val)}"')
                else:
                    lines.append(f"    0x{k:02x}: {val}")

    lines.append("seq:")
    for hf in spec.header_fields:
        lines.extend(_format_ksy_field(hf, indent="  ", is_top_level=True))

    if spec.messages:
        opcode_field = next((f.id for f in spec.header_fields if f.role == "opcode"), "opcode")
        lines.append("  - id: body")
        lines.append("    type:")
        lines.append(f"      switch-on: {opcode_field}")
        lines.append("      cases:")
        for msg in spec.messages:
            lines.append(f"        0x{msg.opcode:02x}: {msg.name}")

    trailer_section = "trailer" if (spec.trailer_fields and not spec.messages) else None
    for tf in spec.trailer_fields:
        lines.extend(_format_ksy_field(tf, indent="  ", is_top_level=True, section=trailer_section))

    if spec.messages:
        lines.append("types:")
        for msg in spec.messages:
            lines.append(f"  {msg.name}:")
            if msg.direction != "both":
                lines.append(f"    ks-direction: {msg.direction}")
            if msg.fields:
                lines.append("    seq:")
                for mf in msg.fields:
                    lines.extend(_format_ksy_field(mf, indent="      ", is_top_level=False))
            else:
                lines.append("    seq: []")

    return "\n".join(lines) + "\n"
