from __future__ import annotations

import json
import keyword
import re
from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Literal

from wirespec.errors import KsySchemaError

_IDENT_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")
_RESERVED_KW = frozenset(
    set(keyword.kwlist)
    | {
        # Lua 5.4 keywords
        "and",
        "break",
        "do",
        "else",
        "elseif",
        "end",
        "false",
        "for",
        "function",
        "goto",
        "if",
        "in",
        "local",
        "nil",
        "not",
        "or",
        "repeat",
        "return",
        "then",
        "true",
        "until",
        "while",
        # C++20 keywords & contextual/alternative tokens
        "alignas",
        "alignof",
        "and_eq",
        "asm",
        "auto",
        "bitand",
        "bitor",
        "bool",
        "case",
        "catch",
        "char",
        "char8_t",
        "char16_t",
        "char32_t",
        "class",
        "compl",
        "concept",
        "const",
        "consteval",
        "constexpr",
        "constinit",
        "const_cast",
        "continue",
        "co_await",
        "co_return",
        "co_yield",
        "decltype",
        "default",
        "delete",
        "double",
        "dynamic_cast",
        "enum",
        "explicit",
        "export",
        "extern",
        "final",
        "float",
        "friend",
        "inline",
        "int",
        "long",
        "mutable",
        "namespace",
        "new",
        "noexcept",
        "not_eq",
        "nullptr",
        "operator",
        "or_eq",
        "override",
        "private",
        "protected",
        "public",
        "register",
        "reinterpret_cast",
        "requires",
        "short",
        "signed",
        "sizeof",
        "static",
        "static_assert",
        "static_cast",
        "struct",
        "switch",
        "template",
        "this",
        "thread_local",
        "throw",
        "try",
        "typedef",
        "typeid",
        "typename",
        "union",
        "unsigned",
        "using",
        "virtual",
        "void",
        "volatile",
        "wchar_t",
        "xor",
        "xor_eq",
    }
)

_RESERVED_MSG_NAMES = frozenset(
    {
        "header",
        "trailer",
        "frame_header",
        "frame_trailer",
        "frame",
        "opcode",
        "dissected_packet",
        "stream_framer",
        "payload_variant",
        "byte_cursor",
    }
)

_RESERVED_MSG_PASCAL = frozenset(
    {
        "Opcode",
        "FrameHeader",
        "FrameTrailer",
        "DissectedPacket",
        "StreamFramer",
        "PayloadVariant",
        "ByteCursor",
    }
)


def is_valid_ident(name: str) -> bool:
    return isinstance(name, str) and bool(_IDENT_RE.match(name)) and name not in _RESERVED_KW


def to_pascal(name: str) -> str:
    parts = [p for p in name.split("_") if p]
    if not parts:
        return "Message"
    return "".join(p[0].upper() + p[1:] for p in parts)


def sanitize_ident(raw: str, prefix: str = "ws_") -> str:
    cleaned = re.sub(r"[^A-Za-z0-9_]", "_", raw).strip("_").lower()
    if not cleaned:
        cleaned = f"{prefix}field"
    if cleaned[0].isdigit():
        cleaned = f"{prefix}{cleaned}"
    if cleaned in _RESERVED_KW:
        cleaned = f"{cleaned}_val"
    return cleaned


class Endian(str, Enum):
    LE = "le"
    BE = "be"


class ScalarKind(str, Enum):
    U8 = "u1"
    U16 = "u2"
    U32 = "u4"
    U64 = "u8"
    I8 = "s1"
    I16 = "s2"
    I32 = "s4"
    F32 = "f4"
    F64 = "f8"
    BYTES = "bytes"
    STR = "str"
    STRZ = "strz"


SCALAR_BYTE_SIZE: dict[ScalarKind, int] = {
    ScalarKind.U8: 1,
    ScalarKind.U16: 2,
    ScalarKind.U32: 4,
    ScalarKind.U64: 8,
    ScalarKind.I8: 1,
    ScalarKind.I16: 2,
    ScalarKind.I32: 4,
    ScalarKind.F32: 4,
    ScalarKind.F64: 8,
}

UNSIGNED_INT_KINDS: frozenset[ScalarKind] = frozenset(
    {ScalarKind.U8, ScalarKind.U16, ScalarKind.U32, ScalarKind.U64}
)

INTEGER_KINDS: frozenset[ScalarKind] = frozenset(
    {
        ScalarKind.U8,
        ScalarKind.U16,
        ScalarKind.U32,
        ScalarKind.U64,
        ScalarKind.I8,
        ScalarKind.I16,
        ScalarKind.I32,
    }
)

VALID_ROLES: frozenset[str] = frozenset({"normal", "magic", "length", "opcode", "seq", "crc32"})


@dataclass
class FieldSpec:
    id: str
    kind: ScalarKind
    endian: Endian | None = None
    size: int | str | None = None  # int fixed, field id ref, or "eos"
    contents: list[int] | None = None  # Fixed magic bytes if present
    enum_name: str | None = None
    role: Literal["normal", "magic", "length", "opcode", "seq", "crc32"] = "normal"
    length_bias: int = 0  # total_frame_len = raw_length_val + length_bias

    def fixed_byte_size(self) -> int | None:
        if self.kind in SCALAR_BYTE_SIZE:
            return SCALAR_BYTE_SIZE[self.kind]
        if isinstance(self.size, int) and not isinstance(self.size, bool):
            return self.size
        if self.kind == ScalarKind.BYTES and self.size is None and self.contents:
            return len(self.contents)
        return None

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "kind": self.kind.value,
            "endian": self.endian.value if self.endian else None,
            "size": self.size,
            "contents": list(self.contents) if self.contents is not None else None,
            "enum_name": self.enum_name,
            "role": self.role,
            "length_bias": self.length_bias,
        }

    @classmethod
    def from_dict(cls, d: dict[str, Any]) -> FieldSpec:
        return cls(
            id=str(d["id"]),
            kind=ScalarKind(d["kind"]),
            endian=Endian(d["endian"]) if d.get("endian") else None,
            size=d.get("size"),
            contents=[int(x) for x in d["contents"]] if d.get("contents") is not None else None,
            enum_name=str(d["enum_name"]) if d.get("enum_name") else None,
            role=d.get("role", "normal"),
            length_bias=int(d.get("length_bias", 0)),
        )


def effective_fixed_size(f: FieldSpec) -> int | None:
    return f.fixed_byte_size()


@dataclass
class MessageSpec:
    opcode: int
    name: str
    fields: list[FieldSpec] = field(default_factory=list)
    direction: Literal["c2s", "s2c", "both"] = "both"

    def to_dict(self) -> dict[str, Any]:
        return {
            "opcode": self.opcode,
            "name": self.name,
            "direction": self.direction,
            "fields": [f.to_dict() for f in self.fields],
        }

    @classmethod
    def from_dict(cls, d: dict[str, Any]) -> MessageSpec:
        return cls(
            opcode=int(d["opcode"]),
            name=str(d["name"]),
            direction=d.get("direction", "both"),
            fields=[FieldSpec.from_dict(x) for x in d.get("fields", [])],
        )


@dataclass(frozen=True)
class StateEdge:
    src_msg: str
    dst_msg: str
    count: int

    def to_dict(self) -> dict[str, Any]:
        return {"src_msg": self.src_msg, "dst_msg": self.dst_msg, "count": self.count}

    @classmethod
    def from_dict(cls, d: dict[str, Any]) -> StateEdge:
        return cls(src_msg=str(d["src_msg"]), dst_msg=str(d["dst_msg"]), count=int(d["count"]))


@dataclass
class WireSpec:
    id: str
    title: str = ""
    transport: Literal["tcp", "udp"] = "tcp"
    default_port: int = 27015
    endian: Endian = Endian.LE
    framing: Literal["length_prefix", "datagram"] = "length_prefix"
    header_fields: list[FieldSpec] = field(default_factory=list)
    trailer_fields: list[FieldSpec] = field(default_factory=list)
    enums: dict[str, dict[int, str]] = field(default_factory=dict)
    messages: list[MessageSpec] = field(default_factory=list)
    state_edges: list[StateEdge] = field(default_factory=list)
    oracle_score: float = 0.0

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "title": self.title,
            "transport": self.transport,
            "default_port": self.default_port,
            "endian": self.endian.value,
            "framing": self.framing,
            "header_fields": [f.to_dict() for f in self.header_fields],
            "trailer_fields": [f.to_dict() for f in self.trailer_fields],
            "enums": {
                ename: {str(k): v for k, v in mapping.items()}
                for ename, mapping in self.enums.items()
            },
            "messages": [m.to_dict() for m in self.messages],
            "state_edges": [e.to_dict() for e in self.state_edges],
            "oracle_score": self.oracle_score,
        }

    @classmethod
    def from_dict(cls, d: dict[str, Any]) -> WireSpec:
        try:
            raw_enums = d.get("enums", {})
            enums: dict[str, dict[int, str]] = {
                str(ename): {
                    int(k, 0) if isinstance(k, str) else int(k): str(v) for k, v in m.items()
                }
                for ename, m in raw_enums.items()
            }
            return cls(
                id=str(d["id"]),
                title=str(d.get("title", "")),
                transport=d.get("transport", "tcp"),
                default_port=int(d.get("default_port", 27015)),
                endian=Endian(d.get("endian", "le")),
                framing=d.get("framing", "length_prefix"),
                header_fields=[FieldSpec.from_dict(x) for x in d.get("header_fields", [])],
                trailer_fields=[FieldSpec.from_dict(x) for x in d.get("trailer_fields", [])],
                enums=enums,
                messages=[MessageSpec.from_dict(x) for x in d.get("messages", [])],
                state_edges=[StateEdge.from_dict(x) for x in d.get("state_edges", [])],
                oracle_score=float(d.get("oracle_score", 0.0)),
            )
        except (KeyError, TypeError, ValueError) as exc:
            raise KsySchemaError(f"Invalid WireSpec dictionary: {exc}") from exc

    def to_json(self) -> str:
        return json.dumps(self.to_dict(), indent=2)

    @classmethod
    def from_json(cls, text: str) -> WireSpec:
        try:
            data = json.loads(text)
        except json.JSONDecodeError as exc:
            raise KsySchemaError(f"Invalid WireSpec JSON: {exc}") from exc
        if not isinstance(data, dict):
            raise KsySchemaError("WireSpec JSON root must be an object")
        return cls.from_dict(data)


def _check_ident(name: str, context: str) -> None:
    if not is_valid_ident(name):
        raise KsySchemaError(f"Invalid or reserved identifier {name!r} in {context}")


def _validate_field(
    f: FieldSpec,
    context: str,
    scope_declared: dict[str, FieldSpec],
    parent_declared: dict[str, FieldSpec] | None = None,
) -> None:
    _check_ident(f.id, context)
    if f.role not in VALID_ROLES:
        raise KsySchemaError(f"Invalid role {f.role!r} on field {context}.{f.id}")
    if f.enum_name is not None:
        _check_ident(f.enum_name, f"{context}.{f.id}.enum_name")
    if isinstance(f.length_bias, bool) or not isinstance(f.length_bias, int):
        raise KsySchemaError(f"Invalid length_bias {f.length_bias!r} on field {context}.{f.id}")

    if f.role == "length" and f.kind not in UNSIGNED_INT_KINDS:
        raise KsySchemaError(
            f"Length field {context}.{f.id} must be an unsigned integer (u1/u2/u4/u8), got {f.kind.value}"
        )
    if f.role == "opcode" and f.kind not in INTEGER_KINDS:
        raise KsySchemaError(
            f"Opcode field {context}.{f.id} must be an integer, got {f.kind.value}"
        )
    if f.role == "crc32" and f.kind != ScalarKind.U32:
        raise KsySchemaError(f"CRC32 field {context}.{f.id} must be u4, got {f.kind.value}")

    if isinstance(f.size, bool):
        raise KsySchemaError(f"Invalid boolean size {f.size!r} on field {context}.{f.id}")
    if isinstance(f.size, int):
        if f.size < 0:
            raise KsySchemaError(f"Negative size {f.size} on field {context}.{f.id}")
    elif isinstance(f.size, str):
        if f.size != "eos":
            ref_field = scope_declared.get(f.size)
            if ref_field is None and parent_declared is not None:
                ref_field = parent_declared.get(f.size)
            if ref_field is None:
                raise KsySchemaError(
                    f"Unknown or forward size reference {f.size!r} in field {context}.{f.id}"
                )
            if ref_field.kind not in INTEGER_KINDS:
                raise KsySchemaError(
                    f"Size reference {f.size!r} in field {context}.{f.id} must reference an integer field, "
                    f"got {ref_field.kind.value}"
                )
    elif f.size is not None:
        raise KsySchemaError(f"Invalid size {f.size!r} on field {context}.{f.id}")

    if f.contents is not None:
        if not isinstance(f.contents, list) or len(f.contents) == 0:
            raise KsySchemaError(f"Field {context}.{f.id} contents must be a non-empty byte list")
        for b in f.contents:
            if isinstance(b, bool) or not isinstance(b, int) or not (0 <= b <= 255):
                raise KsySchemaError(f"Invalid byte {b!r} in contents of field {context}.{f.id}")
        if f.kind in SCALAR_BYTE_SIZE and len(f.contents) != SCALAR_BYTE_SIZE[f.kind]:
            raise KsySchemaError(
                f"Field {context}.{f.id} contents length {len(f.contents)} does not match "
                f"{f.kind.value} width {SCALAR_BYTE_SIZE[f.kind]}"
            )
        if isinstance(f.size, str):
            raise KsySchemaError(
                f"Field {context}.{f.id} cannot combine contents with string size {f.size!r}"
            )
        if isinstance(f.size, int) and f.size != len(f.contents):
            raise KsySchemaError(
                f"Field {context}.{f.id} size {f.size} does not match contents length {len(f.contents)}"
            )


def validate_spec(spec: WireSpec) -> None:
    _check_ident(spec.id, "spec.id")
    if (
        isinstance(spec.default_port, bool)
        or not isinstance(spec.default_port, int)
        or not (1 <= spec.default_port <= 65535)
    ):
        raise KsySchemaError(f"default_port must be in 1..65535, got {spec.default_port}")
    if spec.transport not in ("tcp", "udp"):
        raise KsySchemaError(f"transport must be 'tcp' or 'udp', got {spec.transport!r}")
    if spec.framing not in ("length_prefix", "datagram"):
        raise KsySchemaError(f"framing must be 'length_prefix' or 'datagram', got {spec.framing!r}")
    if not spec.header_fields:
        raise KsySchemaError("spec.header_fields must not be empty")

    for ename, mapping in spec.enums.items():
        _check_ident(ename, "enums")
        if not isinstance(mapping, dict):
            raise KsySchemaError(f"Enum {ename!r} must be a mapping")
        for k, v in mapping.items():
            if isinstance(k, bool) or not isinstance(k, int) or k < 0:
                raise KsySchemaError(
                    f"Enum {ename!r} key must be a non-negative integer, got {k!r}"
                )
            _check_ident(v, f"enum {ename!r}")

    top_ids: set[str] = set()
    header_declared: dict[str, FieldSpec] = {}
    saw_variable_header: FieldSpec | None = None
    for f in spec.header_fields:
        if f.id in top_ids:
            raise KsySchemaError(f"Duplicate header/trailer field id {f.id!r}")
        _validate_field(f, "header_fields", header_declared)
        if f.role == "length" and saw_variable_header is not None:
            raise KsySchemaError(
                f"Variable-sized header field {saw_variable_header.id!r} cannot precede length field {f.id!r}"
            )
        if f.fixed_byte_size() is None and saw_variable_header is None:
            saw_variable_header = f
        top_ids.add(f.id)
        header_declared[f.id] = f

    trailer_declared: dict[str, FieldSpec] = {}
    for f in spec.trailer_fields:
        if f.id in top_ids:
            raise KsySchemaError(f"Duplicate header/trailer field id {f.id!r}")
        _validate_field(f, "trailer_fields", trailer_declared, header_declared)
        top_ids.add(f.id)
        trailer_declared[f.id] = f

    seen_opcodes: set[int] = set()
    seen_msg_names: set[str] = set()
    seen_pascal: set[str] = set()
    seen_upper: set[str] = set()
    for msg in spec.messages:
        if (
            isinstance(msg.opcode, bool)
            or not isinstance(msg.opcode, int)
            or msg.opcode < 0
            or msg.opcode > 0xFFFFFFFF
        ):
            raise KsySchemaError(
                f"Message opcode must be a non-negative 32-bit integer, got {msg.opcode!r}"
            )
        _check_ident(msg.name, f"message {msg.opcode}")
        pname = to_pascal(msg.name)
        uname = msg.name.upper()
        if msg.name.lower() in _RESERVED_MSG_NAMES or pname in _RESERVED_MSG_PASCAL:
            raise KsySchemaError(f"Message name {msg.name!r} collides with internal codegen symbol")
        if msg.opcode in seen_opcodes:
            raise KsySchemaError(f"Duplicate message opcode {msg.opcode}")
        if msg.name in seen_msg_names:
            raise KsySchemaError(f"Duplicate message name {msg.name!r}")
        if pname in seen_pascal:
            raise KsySchemaError(f"Message name {msg.name!r} collides in PascalCase ({pname!r})")
        if uname in seen_upper:
            raise KsySchemaError(f"Message name {msg.name!r} collides in UPPERCASE ({uname!r})")
        if msg.direction not in ("c2s", "s2c", "both"):
            raise KsySchemaError(
                f"Message {msg.name!r} direction must be 'c2s', 's2c', or 'both', got {msg.direction!r}"
            )
        seen_opcodes.add(msg.opcode)
        seen_msg_names.add(msg.name)
        seen_pascal.add(pname)
        seen_upper.add(uname)

        msg_declared: dict[str, FieldSpec] = {}
        for f in msg.fields:
            if f.id in msg_declared:
                raise KsySchemaError(f"Duplicate field id {f.id!r} in message {msg.name!r}")
            _validate_field(f, f"message {msg.name}", msg_declared, header_declared)
            msg_declared[f.id] = f
