from __future__ import annotations

import html
import math
from typing import Any, Sequence

from wirespec.errors import WireSpecError
from wirespec.models import WireSpec, validate_spec
from wirespec.oracle import (
    OracleResult,
    _dissect_frame_unchecked,
    _trailer_byte_size,
    extract_timed_frames,
)
from wirespec.pcap_reader import FlowSession

# Rendering caps: a report is for reading, not for mirroring the capture.
# Without them a 20k-frame capture produced a 24 MB HTML file and a
# single 2 MB frame a 9 MB hex dump.
MAX_REPORT_FRAMES = 1000
MAX_HEX_DUMP_BYTES = 4096
MAX_FIELD_VALUE_CHARS = 512
MAX_SVG_NODES = 128
MAX_SVG_EDGES = 512
MAX_SCHEMA_ROWS = 2048


def _esc(val: Any) -> str:
    # Strip C0/C1-style controls (incl. ESC) in addition to HTML-escaping:
    # html.escape alone passes ESC through, so a hostile title or string
    # field could inject terminal escapes when the report is cat-ed.
    text = "".join(
        ch if (ord(ch) >= 0x20 and ord(ch) != 0x7F) or ch in "\n\t" else "\ufffd" for ch in str(val)
    )
    return html.escape(text, quote=True)


def _format_val(val: Any) -> str:
    if isinstance(val, (bytes, bytearray)):
        text = val[: MAX_FIELD_VALUE_CHARS // 3].hex(" ")
        if len(val) > MAX_FIELD_VALUE_CHARS // 3:
            text += f" ... ({len(val)} bytes total)"
        return text
    if isinstance(val, float):
        return f"{val:.4f}"
    text = str(val)
    if len(text) > MAX_FIELD_VALUE_CHARS:
        text = text[:MAX_FIELD_VALUE_CHARS] + f"... ({len(text)} chars total)"
    return text


def _hex_ascii_dump(raw: bytes) -> str:
    shown = raw[:MAX_HEX_DUMP_BYTES]
    lines: list[str] = []
    for off in range(0, len(shown), 16):
        chunk = shown[off : off + 16]
        hex_part = " ".join(f"{b:02x}" for b in chunk).ljust(47)
        ascii_part = "".join(chr(b) if 0x20 <= b <= 0x7E else "." for b in chunk)
        lines.append(f"{off:04x}  {hex_part}  |{_esc(ascii_part)}|")
    if len(raw) > MAX_HEX_DUMP_BYTES:
        lines.append(f"... hex dump truncated at {MAX_HEX_DUMP_BYTES} of {len(raw)} bytes")
    return "\n".join(lines)


def _render_state_svg(spec: WireSpec) -> str:
    nodes: list[str] = []
    seen: set[str] = set()
    for name in [m.name for m in spec.messages] + [
        name for edge in spec.state_edges for name in (edge.src_msg, edge.dst_msg)
    ]:
        if name not in seen and len(nodes) < MAX_SVG_NODES:
            seen.add(name)
            nodes.append(name)
    rendered_edges = [
        edge for edge in spec.state_edges if edge.src_msg in seen and edge.dst_msg in seen
    ][:MAX_SVG_EDGES]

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

    for edge in rendered_edges:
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
    *,
    max_frames: int = MAX_REPORT_FRAMES,
) -> str:
    validate_spec(spec)
    if isinstance(max_frames, bool) or not isinstance(max_frames, int) or max_frames < 0:
        raise WireSpecError(f"max_frames must be a non-negative integer, got {max_frames!r}")
    title = spec.title or spec.id
    score_val = oracle.score if oracle is not None else spec.oracle_score
    extracted = extract_timed_frames(spec, flows, limit=max_frames)
    timed_rows = extracted.frames

    # Dissect rendered frames with one spec validation, capturing
    # per-frame errors instead of aborting the report.
    msg_by_op = {m.opcode: m for m in spec.messages}
    trailer_sz = _trailer_byte_size(spec)
    dissected_rows: list[dict[str, Any] | WireSpecError] = []
    for timed in timed_rows:
        try:
            dissected_rows.append(_dissect_frame_unchecked(spec, timed.raw, msg_by_op, trailer_sz))
        except WireSpecError as exc:
            dissected_rows.append(exc)

    packet_cards: list[str] = []
    for idx, timed in enumerate(timed_rows, start=1):
        ts_us, direction, src, dst, raw = (
            timed.ts_us,
            timed.direction,
            timed.src,
            timed.dst,
            timed.raw,
        )
        dir_badge = "C2S &rarr;" if direction == "c2s" else "&larr; S2C"
        dir_cls = "dir-c2s" if direction == "c2s" else "dir-s2c"
        tree_rows: list[str] = []
        op_label = "unknown"
        msg_label = "unparsed"
        err_note = ""
        dissected_or_err = dissected_rows[idx - 1]
        try:
            if isinstance(dissected_or_err, WireSpecError):
                raise dissected_or_err
            dissected = dissected_or_err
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

    if len(schema_rows) > MAX_SCHEMA_ROWS:
        schema_rows = schema_rows[:MAX_SCHEMA_ROWS] + [
            f'<tr><td colspan="4">... schema table truncated at {MAX_SCHEMA_ROWS} rows</td></tr>'
        ]

    frames_note = ""
    if extracted.total > len(timed_rows) or extracted.truncated:
        frames_note = (
            f'<p style="color:#94a3b8">Showing first {len(timed_rows)} of '
            f"{extracted.total} frames"
            + (" (scan truncated; more frames may exist)" if extracted.truncated else "")
            + ".</p>"
        )
    if extracted.framing_errors:
        frames_note += (
            f'<p style="color:#fca5a5">{extracted.framing_errors} stream(s) '
            "abandoned on invalid framing.</p>"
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
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; img-src data:; base-uri 'none'; form-action 'none'"/>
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
      <span class="pill">Frames: {extracted.total}</span>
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
    {frames_note}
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
