from __future__ import annotations

import html
import math
import struct
from typing import Any, Sequence

from wirespec.errors import KsySchemaError, WireSpecError
from wirespec.models import (
    SCALAR_BYTE_SIZE,
    UNSIGNED_INT_KINDS,
    Endian,
    ScalarKind,
    WireSpec,
    validate_spec,
)
from wirespec.oracle import OracleResult, dissect_frame_py
from wirespec.pcap_reader import FlowSession


def _esc(val: Any) -> str:
    return html.escape(str(val), quote=True)


def _format_val(val: Any) -> str:
    if isinstance(val, (bytes, bytearray)):
        return val.hex(" ")
    if isinstance(val, float):
        return f"{val:.4f}"
    return str(val)


def _hex_ascii_dump(raw: bytes) -> str:
    lines: list[str] = []
    for off in range(0, len(raw), 16):
        chunk = raw[off : off + 16]
        hex_part = " ".join(f"{b:02x}" for b in chunk).ljust(47)
        ascii_part = "".join(chr(b) if 0x20 <= b <= 0x7E else "." for b in chunk)
        lines.append(f"{off:04x}  {hex_part}  |{_esc(ascii_part)}|")
    return "\n".join(lines)


def _extract_timed_frames(
    spec: WireSpec, flows: Sequence[FlowSession]
) -> list[tuple[int, str, str, str, bytes]]:
    rows: list[tuple[int, str, str, str, bytes]] = []
    matching_flows = [fl for fl in flows if fl.transport == spec.transport]
    if spec.transport == "udp" or spec.framing == "datagram":
        for flow in matching_flows:
            c_ep = f"{flow.client_endpoint[0]}:{flow.client_endpoint[1]}"
            s_ep = f"{flow.server_endpoint[0]}:{flow.server_endpoint[1]}"
            for turn in flow.turns:
                if not turn.data:
                    continue
                src, dst = (c_ep, s_ep) if turn.direction == "c2s" else (s_ep, c_ep)
                rows.append((turn.ts_us, turn.direction, src, dst, turn.data))
        rows.sort(key=lambda r: r[0])
        return rows

    # TCP length_prefix
    len_off = 0
    len_field = None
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

    if len_field is None:
        return rows
    if len_field.kind not in UNSIGNED_INT_KINDS:
        raise KsySchemaError(f"Length field {len_field.id!r} must be an unsigned integer")

    len_sz = SCALAR_BYTE_SIZE[len_field.kind]
    len_ch_map: dict[ScalarKind, str] = {
        ScalarKind.U8: "B",
        ScalarKind.U16: "H",
        ScalarKind.U32: "I",
        ScalarKind.U64: "Q",
    }
    eff = len_field.endian or spec.endian
    fmt = ("<" if eff == Endian.LE else ">") + len_ch_map[len_field.kind]

    for flow in matching_flows:
        c_ep = f"{flow.client_endpoint[0]}:{flow.client_endpoint[1]}"
        s_ep = f"{flow.server_endpoint[0]}:{flow.server_endpoint[1]}"
        for direction, stream in (("c2s", flow.c2s_stream), ("s2c", flow.s2c_stream)):
            if not stream:
                continue
            src, dst = (c_ep, s_ep) if direction == "c2s" else (s_ep, c_ep)
            turn_offsets: list[tuple[int, int]] = []
            cur = 0
            for t in flow.turns:
                if t.direction == direction and t.data:
                    turn_offsets.append((cur, t.ts_us))
                    cur += len(t.data)
            pos = 0
            while pos + len_off + len_sz <= len(stream):
                raw_len = struct.unpack_from(fmt, stream, pos + len_off)[0]
                flen = int(raw_len) + len_field.length_bias
                if flen < len_off + len_sz or pos + flen > len(stream):
                    break
                ts_us = turn_offsets[0][1] if turn_offsets else 0
                for start_off, t_ts in turn_offsets:
                    if start_off <= pos:
                        ts_us = t_ts
                    else:
                        break
                rows.append((ts_us, direction, src, dst, stream[pos : pos + flen]))
                pos += flen
    rows.sort(key=lambda r: r[0])
    return rows


def _render_state_svg(spec: WireSpec) -> str:
    nodes: list[str] = [m.name for m in spec.messages]
    for edge in spec.state_edges:
        if edge.src_msg not in nodes:
            nodes.append(edge.src_msg)
        if edge.dst_msg not in nodes:
            nodes.append(edge.dst_msg)

    if not nodes:
        return '<svg viewBox="0 0 600 120" width="100%" height="120"><text x="20" y="60" fill="#94a3b8">No message states defined</text></svg>'

    width = 760
    height = 280
    cx, cy = width / 2.0, height / 2.0
    rx, ry = 250.0, 92.0
    coords: dict[str, tuple[float, float]] = {}

    if len(nodes) == 1:
        coords[nodes[0]] = (cx, cy)
    else:
        for idx, name in enumerate(nodes):
            angle = -math.pi / 2.0 + (2.0 * math.pi * idx) / len(nodes)
            coords[name] = (cx + rx * math.cos(angle), cy + ry * math.sin(angle))

    svg_parts: list[str] = [
        f'<svg viewBox="0 0 {width} {height}" width="100%" height="{height}" xmlns="http://www.w3.org/2000/svg">',
        "<defs>",
        '<marker id="ws-arrow" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="7" markerHeight="7" orient="auto-start-reverse">',
        '<path d="M 0 1 L 10 5 L 0 9 z" fill="#38bdf8"/>',
        "</marker>",
        "</defs>",
    ]

    for edge in spec.state_edges:
        x1, y1 = coords[edge.src_msg]
        x2, y2 = coords[edge.dst_msg]
        if edge.src_msg == edge.dst_msg:
            svg_parts.append(
                f'<path d="M {x1 - 20:.1f} {y1 - 18:.1f} C {x1 - 50:.1f} {y1 - 70:.1f}, {x1 + 50:.1f} {y1 - 70:.1f}, {x1 + 20:.1f} {y1 - 18:.1f}" '
                'fill="none" stroke="#38bdf8" stroke-width="1.8" marker-end="url(#ws-arrow)"/>'
            )
            lx, ly = x1, y1 - 58.0
        else:
            dx, dy = x2 - x1, y2 - y1
            dist = math.hypot(dx, dy) or 1.0
            ux, uy = dx / dist, dy / dist
            sx, sy = x1 + ux * 58.0, y1 + uy * 22.0
            ex, ey = x2 - ux * 58.0, y2 - uy * 22.0
            mx, my = (sx + ex) / 2.0 - uy * 22.0, (sy + ey) / 2.0 + ux * 22.0
            svg_parts.append(
                f'<path d="M {sx:.1f} {sy:.1f} Q {mx:.1f} {my:.1f} {ex:.1f} {ey:.1f}" '
                'fill="none" stroke="#38bdf8" stroke-width="1.8" marker-end="url(#ws-arrow)"/>'
            )
            lx, ly = (sx + 2 * mx + ex) / 4.0, (sy + 2 * my + ey) / 4.0
        svg_parts.append(
            f'<text x="{lx:.1f}" y="{ly:.1f}" fill="#f8fafc" font-size="11" text-anchor="middle" '
            f'font-family="ui-monospace, monospace">{_esc(edge.count)}x</text>'
        )

    for name in nodes:
        x, y = coords[name]
        svg_parts.append(
            f'<rect x="{x - 66:.1f}" y="{y - 18:.1f}" width="132" height="36" rx="8" '
            'fill="#1e293b" stroke="#38bdf8" stroke-width="1.5"/>'
        )
        svg_parts.append(
            f'<text x="{x:.1f}" y="{y + 4:.1f}" fill="#f1f5f9" font-size="12" text-anchor="middle" '
            f'font-family="ui-monospace, monospace">{_esc(name)}</text>'
        )

    svg_parts.append("</svg>")
    return "\n".join(svg_parts)


def generate_html_report(
    spec: WireSpec,
    flows: Sequence[FlowSession] = (),
    oracle: OracleResult | None = None,
) -> str:
    validate_spec(spec)
    title = spec.title or spec.id
    score_val = oracle.score if oracle is not None else spec.oracle_score
    timed_rows = _extract_timed_frames(spec, flows)

    packet_cards: list[str] = []
    for idx, (ts_us, direction, src, dst, raw) in enumerate(timed_rows, start=1):
        dir_badge = "C2S &rarr;" if direction == "c2s" else "&larr; S2C"
        dir_cls = "dir-c2s" if direction == "c2s" else "dir-s2c"
        tree_rows: list[str] = []
        op_label = "unknown"
        msg_label = "unparsed"
        err_note = ""
        try:
            dissected = dissect_frame_py(spec, raw)
            if dissected["opcode"] is not None:
                op_label = f"0x{int(dissected['opcode']):02x}"
            msg_label = dissected["message"] or "unknown"
            for fid, foff, fsz, fval in dissected["fields"]:
                tree_rows.append(
                    "<tr>"
                    f"<td><code>{_esc(fid)}</code></td>"
                    f"<td>{foff}</td>"
                    f"<td>{fsz}</td>"
                    f"<td><code>{_esc(_format_val(fval))}</code></td>"
                    "</tr>"
                )
        except WireSpecError as exc:
            err_note = f'<div class="err-box">{_esc(exc)}</div>'

        card = (
            f'<details class="pkt-card" data-dir="{_esc(direction)}">'
            "<summary>"
            f'<span class="pkt-idx">#{idx}</span>'
            f'<span class="badge {dir_cls}">{dir_badge}</span>'
            f'<span class="ep">{_esc(src)} &rarr; {_esc(dst)}</span>'
            f'<span class="msg-name">{_esc(msg_label)} ({_esc(op_label)})</span>'
            f'<span class="pkt-meta">{len(raw)} B &middot; t={ts_us} us</span>'
            "</summary>"
            '<div class="pkt-body">'
            f"{err_note}"
            '<div class="grid-2">'
            "<div><h4>Wireshark Byte-Tree</h4><table><thead><tr><th>Field</th><th>Off</th><th>Len</th><th>Value</th></tr></thead>"
            f"<tbody>{''.join(tree_rows)}</tbody></table></div>"
            f'<div><h4>Hex / ASCII Dump</h4><pre class="hex">{_hex_ascii_dump(raw)}</pre></div>'
            "</div>"
            "</div>"
            "</details>"
        )
        packet_cards.append(card)

    schema_rows: list[str] = []
    for hf in spec.header_fields:
        schema_rows.append(
            f"<tr><td>header</td><td><code>{_esc(hf.id)}</code></td>"
            f"<td>{_esc(hf.kind.value)}</td><td>{_esc(hf.role)}</td></tr>"
        )
    for msg in spec.messages:
        for mf in msg.fields:
            schema_rows.append(
                f"<tr><td>{_esc(msg.name)} (0x{msg.opcode:02x})</td>"
                f"<td><code>{_esc(mf.id)}</code></td>"
                f"<td>{_esc(mf.kind.value)}</td><td>{_esc(mf.size if mf.size is not None else '-')}</td></tr>"
            )
    for tf in spec.trailer_fields:
        schema_rows.append(
            f"<tr><td>trailer</td><td><code>{_esc(tf.id)}</code></td>"
            f"<td>{_esc(tf.kind.value)}</td><td>{_esc(tf.role)}</td></tr>"
        )

    oracle_pills = ""
    if oracle is not None:
        g1 = "PASS" if oracle.gate1_passed else "FAIL"
        g2 = "PASS" if oracle.gate2_passed else "FAIL"
        g3 = "PASS" if oracle.gate3_passed else "FAIL"
        oracle_pills = (
            f'<span class="pill">Gate 1 Coverage: {_esc(g1)} ({oracle.coverage_rate * 100:.0f}%)</span>'
            f'<span class="pill">Gate 2 Lua: {_esc(g2)} ({oracle.lua_integrity_rate * 100:.0f}%)</span>'
            f'<span class="pill">Gate 3 Fuzzer: {_esc(g3)} ({oracle.reassembly_pass_rate * 100:.0f}%)</span>'
        )

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8"/>
<meta name="viewport" content="width=device-width, initial-scale=1"/>
<title>{_esc(title)} — wirespec Inspector</title>
<style>
  :root {{
    --bg: #0b1120; --panel: #111827; --border: #1e293b; --text: #e2e8f0;
    --muted: #94a3b8; --accent: #38bdf8; --c2s: #22c55e; --s2c: #a855f7;
  }}
  * {{ box-sizing: border-box; }}
  body {{ margin: 0; font-family: system-ui, -apple-system, sans-serif; background: var(--bg); color: var(--text); padding: 24px; }}
  .wrap {{ max-width: 1180px; margin: 0 auto; }}
  .hero {{ background: var(--panel); border: 1px solid var(--border); border-radius: 12px; padding: 20px; margin-bottom: 20px; }}
  .hero h1 {{ margin: 0 0 8px 0; font-size: 22px; }}
  .pills {{ display: flex; flex-wrap: wrap; gap: 8px; margin-top: 10px; }}
  .pill {{ background: #1e293b; border: 1px solid #334155; border-radius: 999px; padding: 4px 12px; font-size: 12px; color: #cbd5e1; }}
  .pill.score {{ border-color: var(--accent); color: var(--accent); font-weight: 600; }}
  .card {{ background: var(--panel); border: 1px solid var(--border); border-radius: 12px; padding: 18px; margin-bottom: 20px; }}
  .card h2 {{ margin: 0 0 12px 0; font-size: 16px; color: var(--accent); }}
  .toolbar {{ display: flex; gap: 8px; margin-bottom: 12px; }}
  .btn {{ background: #1e293b; color: var(--text); border: 1px solid #334155; border-radius: 6px; padding: 6px 12px; cursor: pointer; font-size: 12px; }}
  .btn:hover {{ border-color: var(--accent); }}
  .pkt-card {{ border: 1px solid var(--border); border-radius: 8px; margin-bottom: 8px; background: #0f172a; }}
  .pkt-card summary {{ display: flex; flex-wrap: wrap; gap: 10px; align-items: center; padding: 10px 14px; cursor: pointer; font-size: 13px; }}
  .pkt-idx {{ color: var(--muted); font-family: ui-monospace, monospace; }}
  .badge {{ padding: 2px 8px; border-radius: 4px; font-size: 11px; font-weight: 600; }}
  .dir-c2s {{ background: rgba(34,197,94,.15); color: var(--c2s); }}
  .dir-s2c {{ background: rgba(168,85,247,.15); color: var(--s2c); }}
  .ep {{ color: var(--muted); font-family: ui-monospace, monospace; font-size: 12px; }}
  .msg-name {{ color: var(--accent); font-weight: 600; }}
  .pkt-meta {{ margin-left: auto; color: var(--muted); font-size: 12px; font-family: ui-monospace, monospace; }}
  .pkt-body {{ padding: 12px 14px; border-top: 1px solid var(--border); }}
  .grid-2 {{ display: grid; grid-template-columns: 1fr 1fr; gap: 16px; }}
  @media (max-width: 860px) {{ .grid-2 {{ grid-template-columns: 1fr; }} }}
  table {{ width: 100%; border-collapse: collapse; font-size: 12px; }}
  th, td {{ text-align: left; padding: 6px 8px; border-bottom: 1px solid var(--border); }}
  th {{ color: var(--muted); font-weight: 600; }}
  pre.hex {{ background: #020617; border: 1px solid var(--border); border-radius: 6px; padding: 10px; font-size: 11px; overflow-x: auto; color: #cbd5e1; margin: 0; }}
  .err-box {{ background: rgba(239,68,68,.15); border: 1px solid #ef4444; color: #fecaca; padding: 8px; border-radius: 6px; margin-bottom: 10px; font-size: 12px; }}
</style>
</head>
<body>
<div class="wrap">
  <div class="hero">
    <h1>{_esc(title)} <span style="color:#64748b">({_esc(spec.id)})</span></h1>
    <div class="pills">
      <span class="pill score">Oracle Score: {score_val:.2f} / 100</span>
      <span class="pill">Transport: {_esc(spec.transport.upper())} : {spec.default_port}</span>
      <span class="pill">Endian: {_esc(spec.endian.value.upper())}</span>
      <span class="pill">Framing: {_esc(spec.framing)}</span>
      <span class="pill">Messages: {len(spec.messages)}</span>
      <span class="pill">Frames: {len(timed_rows)}</span>
      {oracle_pills}
    </div>
  </div>

  <div class="card">
    <h2>Protocol State Machine</h2>
    {_render_state_svg(spec)}
  </div>

  <div class="card">
    <h2>Packet Sequence Waterfall &amp; Byte-Tree Inspector</h2>
    <div class="toolbar">
      <button class="btn" type="button" onclick="filterDir('all')">All ({len(timed_rows)})</button>
      <button class="btn" type="button" onclick="filterDir('c2s')">Client &rarr; Server</button>
      <button class="btn" type="button" onclick="filterDir('s2c')">Server &rarr; Client</button>
    </div>
    {"".join(packet_cards) if packet_cards else '<p style="color:#94a3b8">No captured frames provided.</p>'}
  </div>

  <div class="card">
    <h2>Inferred Wire Schema</h2>
    <table>
      <thead><tr><th>Scope</th><th>Field</th><th>Type</th><th>Role / Size</th></tr></thead>
      <tbody>{"".join(schema_rows)}</tbody>
    </table>
  </div>
</div>
<script>
function filterDir(dir) {{
  var cards = document.querySelectorAll('.pkt-card');
  for (var i = 0; i < cards.length; i++) {{
    var d = cards[i].getAttribute('data-dir');
    cards[i].style.display = (dir === 'all' || d === dir) ? '' : 'none';
  }}
}}
</script>
</body>
</html>
"""
