from __future__ import annotations

import argparse
import json
import math
import sys
from pathlib import Path
from typing import Any, Sequence

from wirespec import __version__
from wirespec.codegen_cpp import generate_cpp_dissector
from wirespec.codegen_lua import generate_wireshark_lua
from wirespec.codegen_py import generate_python_codec
from wirespec.errors import KsySchemaError, WireSpecError
from wirespec.infer import infer_wirespec
from wirespec.ksy_parser import dump_ksy, load_ksy
from wirespec.models import MAX_SPEC_TEXT_BYTES, WireSpec, validate_spec
from wirespec.oracle import (
    MAX_TRIALS,
    _dissect_frame_unchecked,
    _trailer_byte_size,
    extract_timed_frames,
    verify_wirespec,
)
from wirespec.pcap_reader import read_flows
from wirespec.report_html import generate_html_report


def _sanitize_terminal(text: object) -> str:
    """Strip ESC/control/bidi sequences from untrusted text before printing.

    Spec ids, file paths and error messages can carry terminal escape
    sequences (OSC hyperlinks/clipboard, screen clearing) from a crafted
    spec/capture name; render anything non-printable visibly instead.
    """
    return "".join(ch if ch in "\n\t" or ch.isprintable() else "\ufffd" for ch in str(text))


def _load_spec_file(path: Path) -> WireSpec:
    # Bounded read: a spec is a schema, not a data file.
    with path.open("rb") as fh:
        raw = fh.read(MAX_SPEC_TEXT_BYTES + 1)
    if len(raw) > MAX_SPEC_TEXT_BYTES:
        raise KsySchemaError(f"Spec file {path} exceeds the {MAX_SPEC_TEXT_BYTES}-byte cap")
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise KsySchemaError(f"Spec file {path} is not valid UTF-8 text: {exc}") from exc
    if path.suffix.lower() == ".ksy":
        return load_ksy(text)
    if path.suffix.lower() == ".json":
        spec = WireSpec.from_json(text)
        validate_spec(spec)
        return spec
    if text.lstrip().startswith("{"):
        spec = WireSpec.from_json(text)
        validate_spec(spec)
        return spec
    return load_ksy(text)


def _write_output(content: str, out_path: str | None) -> None:
    if out_path:
        dest = Path(out_path)
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_text(content, encoding="utf-8")
    else:
        sys.stdout.write(content)
        if not content.endswith("\n"):
            sys.stdout.write("\n")


def _cmd_pcap_info(args: argparse.Namespace) -> int:
    flows = read_flows(args.capture, port_hint=args.port)
    summary = [
        {
            "transport": fl.transport,
            "client": f"{fl.client_endpoint[0]}:{fl.client_endpoint[1]}",
            "server": f"{fl.server_endpoint[0]}:{fl.server_endpoint[1]}",
            "c2s_bytes": len(fl.c2s_stream),
            "s2c_bytes": len(fl.s2c_stream),
            "turns": len(fl.turns),
        }
        for fl in flows
    ]
    print(json.dumps({"capture": str(args.capture), "flows": summary}, indent=2))
    return 0


def _cmd_infer(args: argparse.Namespace) -> int:
    flows = read_flows(args.capture, port_hint=args.port)
    spec, oracle = infer_wirespec(flows, protocol_id=args.id, port_hint=args.port)

    use_ksy = args.format == "ksy" or (
        args.output is not None and Path(args.output).suffix.lower() == ".ksy"
    )
    rendered = dump_ksy(spec) if use_ksy else spec.to_json()
    _write_output(rendered, args.output)
    if args.output:
        print(
            f"Inferred {_sanitize_terminal(spec.id)} ({spec.transport}/{spec.framing}, "
            f"{len(spec.messages)} msgs) -> {_sanitize_terminal(args.output)} | Oracle: {oracle.score:.2f}/100 "
            f"(passed={oracle.passed})"
        )
    return 0 if oracle.passed else 1


def _cmd_verify(args: argparse.Namespace) -> int:
    spec = _load_spec_file(Path(args.spec))
    flows = read_flows(args.pcap, port_hint=spec.default_port) if args.pcap else ()
    res = verify_wirespec(spec, flows, trials=args.trials, seed=args.seed)
    report = {
        "spec_id": spec.id,
        "score": res.score,
        "passed": res.passed,
        "gate1_coverage": res.coverage_rate,
        "gate2_lua_integrity": res.lua_integrity_rate,
        "gate3_reassembly": res.reassembly_pass_rate,
        "frames_checked": res.frames_checked,
        "failures": res.failures,
    }
    print(json.dumps(report, indent=2))
    return 0 if res.passed else 1


def _cmd_compile(args: argparse.Namespace) -> int:
    spec = _load_spec_file(Path(args.spec))
    if args.lang == "wireshark-lua":
        rendered = generate_wireshark_lua(spec)
    elif args.lang == "cpp":
        rendered = generate_cpp_dissector(spec)
    elif args.lang == "python":
        rendered = generate_python_codec(spec)
    elif args.lang == "ksy":
        rendered = dump_ksy(spec)
    else:
        raise WireSpecError(f"Unsupported compile language: {args.lang}")

    _write_output(rendered, args.output)
    return 0


def _cmd_inspect(args: argparse.Namespace) -> int:
    if args.spec:
        spec = _load_spec_file(Path(args.spec))
        port_hint = args.port if args.port is not None else spec.default_port
        flows = read_flows(args.capture, port_hint=port_hint)
        oracle = verify_wirespec(spec, flows)
    else:
        flows = read_flows(args.capture, port_hint=args.port)
        spec, oracle = infer_wirespec(flows, protocol_id=args.id, port_hint=args.port)
    html_doc = generate_html_report(spec, flows, oracle)
    _write_output(html_doc, args.output)
    if args.output:
        print(
            f"Wrote HTML5 Packet Inspector -> {_sanitize_terminal(args.output)} "
            f"(Oracle {oracle.score:.2f}/100)"
        )
    return 0


def _port_arg(raw: str) -> int:
    try:
        port = int(raw, 10)
    except ValueError:
        raise argparse.ArgumentTypeError(f"invalid port: {raw!r}") from None
    if not (1 <= port <= 65535):
        raise argparse.ArgumentTypeError(f"port must be in 1..65535, got {port}")
    return port


def _trials_arg(raw: str) -> int:
    try:
        trials = int(raw, 10)
    except ValueError:
        raise argparse.ArgumentTypeError(f"invalid trials: {raw!r}") from None
    if not (1 <= trials <= MAX_TRIALS):
        raise argparse.ArgumentTypeError(f"trials must be in 1..{MAX_TRIALS}, got {trials}")
    return trials


def _limit_arg(raw: str) -> int:
    try:
        limit = int(raw, 10)
    except ValueError:
        raise argparse.ArgumentTypeError(f"invalid limit: {raw!r}") from None
    if limit < 0:
        raise argparse.ArgumentTypeError(f"limit must be non-negative, got {limit}")
    return limit


def _json_safe_value(val: Any) -> Any:
    """Render a dissected field value as strict JSON (no NaN/Infinity)."""
    if isinstance(val, (bytes, bytearray)):
        return "0x" + bytes(val).hex()
    if isinstance(val, float):
        if math.isnan(val):
            return "NaN"
        if math.isinf(val):
            return "Infinity" if val > 0 else "-Infinity"
        return val
    return val


def _cmd_dissect(args: argparse.Namespace) -> int:
    """Dissect capture frames against a spec, one JSON object per line."""
    spec = _load_spec_file(Path(args.spec))
    port_hint = args.port if args.port is not None else spec.default_port
    flows = read_flows(args.capture, port_hint=port_hint)
    if flows and all(fl.transport != spec.transport for fl in flows):
        print(
            f"error: capture has no {spec.transport.upper()} flows for spec "
            f"{_sanitize_terminal(spec.id)!r}",
            file=sys.stderr,
        )
        return 1
    extracted = extract_timed_frames(spec, flows, limit=args.limit)
    msg_by_op = {m.opcode: m for m in spec.messages}
    trailer_sz = _trailer_byte_size(spec)

    lines: list[str] = []
    errors = 0
    for idx, timed in enumerate(extracted.frames, start=1):
        row: dict[str, Any] = {
            "index": idx,
            "ts_us": timed.ts_us,
            "direction": timed.direction,
            "src": timed.src,
            "dst": timed.dst,
            "length": len(timed.raw),
        }
        try:
            dissected = _dissect_frame_unchecked(spec, timed.raw, msg_by_op, trailer_sz)
            row["opcode"] = dissected["opcode"]
            row["message"] = dissected["message"]
            row["fields"] = {
                fid: _json_safe_value(fval) for fid, _off, _sz, fval in dissected["fields"]
            }
        except WireSpecError as exc:
            errors += 1
            row["opcode"] = None
            row["message"] = None
            row["error"] = str(exc)
        lines.append(json.dumps(row, allow_nan=False))
    _write_output("\n".join(lines) + ("\n" if lines else ""), args.output)
    if extracted.truncated:
        print(
            "warning: frame scan truncated; more frames may exist in capture",
            file=sys.stderr,
        )
    if extracted.framing_errors:
        print(
            f"warning: {extracted.framing_errors} stream(s) abandoned on invalid framing",
            file=sys.stderr,
        )
    return 1 if (errors or extracted.framing_errors) else 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="wirespec",
        description="Zero-dependency .pcapng protocol reverse engineer and .ksy to Wireshark Lua & C++20 compiler",
    )
    parser.add_argument("--version", action="version", version=f"wirespec {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    p_info = sub.add_parser("pcap-info", help="Summarize reassembled flows in a .pcap/.pcapng file")
    p_info.add_argument("capture", help="Path to .pcap or .pcapng file")
    p_info.add_argument("--port", type=_port_arg, default=None, help="Optional server port hint")
    p_info.set_defaults(func=_cmd_pcap_info)

    p_infer = sub.add_parser("infer", help="Infer protocol WireSpec and run 3-Gate Oracle")
    p_infer.add_argument("capture", help="Path to .pcap or .pcapng file")
    p_infer.add_argument("--id", default="inferred_proto", help="Protocol identifier")
    p_infer.add_argument("--port", type=_port_arg, default=None, help="Optional server port hint")
    p_infer.add_argument("--format", choices=["json", "ksy"], default="json", help="Output format")
    p_infer.add_argument("-o", "--output", default=None, help="Output file path")
    p_infer.set_defaults(func=_cmd_infer)

    p_ver = sub.add_parser("verify", help="Run 3-Gate Verification Oracle on a .json or .ksy spec")
    p_ver.add_argument("spec", help="Path to WireSpec .json or Kaitai .ksy file")
    p_ver.add_argument(
        "--pcap", default=None, help="Optional .pcap/.pcapng capture to verify against"
    )
    p_ver.add_argument(
        "--trials", type=_trials_arg, default=100, help="Number of TCP split fuzzer trials"
    )
    p_ver.add_argument("--seed", type=int, default=0x57535043, help="Deterministic fuzzer seed")
    p_ver.set_defaults(func=_cmd_verify)

    p_cmp = sub.add_parser(
        "compile", help="Compile .json or .ksy spec to Lua, C++20, Python, or .ksy"
    )
    p_cmp.add_argument("spec", help="Path to WireSpec .json or Kaitai .ksy file")
    p_cmp.add_argument(
        "--lang",
        required=True,
        choices=["wireshark-lua", "cpp", "python", "ksy"],
        help="Target output language",
    )
    p_cmp.add_argument("-o", "--output", default=None, help="Output file path")
    p_cmp.set_defaults(func=_cmd_compile)

    p_ins = sub.add_parser("inspect", help="Generate standalone dark-mode HTML5 packet inspector")
    p_ins.add_argument("capture", help="Path to .pcap or .pcapng file")
    p_ins.add_argument("--spec", default=None, help="Optional .json or .ksy spec (else inferred)")
    p_ins.add_argument("--id", default="inferred_proto", help="Protocol identifier if inferring")
    p_ins.add_argument("--port", type=_port_arg, default=None, help="Optional server port hint")
    p_ins.add_argument("-o", "--output", default=None, help="Output HTML file path")
    p_ins.set_defaults(func=_cmd_inspect)

    p_dis = sub.add_parser("dissect", help="Dissect capture frames against a spec as JSON Lines")
    p_dis.add_argument("capture", help="Path to .pcap or .pcapng file")
    p_dis.add_argument("--spec", required=True, help="Path to WireSpec .json or Kaitai .ksy file")
    p_dis.add_argument("--port", type=_port_arg, default=None, help="Optional server port hint")
    p_dis.add_argument(
        "--limit",
        type=_limit_arg,
        default=None,
        help="Only dissect the first N frames (chronological)",
    )
    p_dis.add_argument("-o", "--output", default=None, help="Output JSONL file path")
    p_dis.set_defaults(func=_cmd_dissect)

    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(list(argv) if argv is not None else None)
    try:
        return int(args.func(args))
    except BrokenPipeError:
        return 1
    except (WireSpecError, OSError) as exc:
        print(f"error: {_sanitize_terminal(exc)}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
