from __future__ import annotations


class WireSpecError(Exception):
    """Base exception for all wirespec errors."""


class PcapFormatError(WireSpecError):
    """Raised when a .pcap or .pcapng capture is malformed or unsupported."""


class KsySchemaError(WireSpecError):
    """Raised when a .ksy YAML schema or WireSpec JSON is invalid."""


class ProtocolInferenceError(WireSpecError):
    """Raised when framing or opcode inference fails on captured streams."""
