# Changelog

## 0.2.0 — 2026-12-12

Audit + hardening pass over the whole codebase, plus one new feature.
No public API removals; behaviour changes are listed under *Changed*.

### Added

- **`wirespec dissect <capture> --spec <spec> [--limit N] [-o out.jsonl]`** —
  dissect capture frames against a `.ksy`/`.json` spec as JSON Lines
  (index, timestamp, direction, endpoints, opcode, message, typed field
  values; bytes as `0x…` hex, non-finite floats as strings). Frames that
  fail dissection are emitted as `{"error": …}` rows and the exit code is
  1 if any frame errored, framing was abandoned, or the capture has no
  flows of the spec's transport.
- `wirespec.oracle.extract_timed_frames()` — chronological frame
  extraction with metadata, framing-error accounting, and a scan cap;
  only `limit` frames are materialized.
- `wirespec.oracle.dissect_frames_py()` — batch dissection validating
  the spec once instead of per frame.
- Capture reader: IPv6 extension-header walking (hop-by-hop, routing,
  destination options, AH), Linux cooked capture linktypes 113 (SLL)
  and 276 (SLL2), pcapng Simple Packet Blocks, and pcapng `if_tsresol`
  timestamp-resolution conversion (previously assumed microseconds).
- Generated Python codec: `MAX_FRAME_SIZE` constant and
  `StreamFramer(max_frame_size=…)`; oversized PDU claims are rejected
  instead of buffered forever.

### Fixed (security / robustness)

- KSY parser `RecursionError` on deeply nested flow collections
  (`[[[…]]]`) and deep block indentation — now a typed
  `KsySchemaError` at 64 nesting levels. Duplicate YAML keys rejected.
  Thousand-digit integer literals rejected before conversion.
- JSON spec `RecursionError` on deeply nested documents and uncaught
  `ValueError` on >4300-digit integers — now typed errors.
- Identifier validation used `re.match` with `$`, which also matches
  before a trailing newline: `"opcode\n"` was a "valid" identifier and
  broke generated dissectors. Identifiers now `fullmatch`.
- Strict spec typing: float/bool opcodes were silently truncated
  (`int(1.9) == 1`), `enums: []` crashed with `AttributeError`, string
  `contents` was iterated per character, etc. All now typed errors.
- Spec amplification caps: messages (4096), fields (1024/scope,
  16384 total), enums, state edges, magic `contents` (4096 B — codegen
  emits per-byte checks), fixed field size (16 MiB — oracle synthesis),
  `length_bias` (±16 MiB — larger values overflow generated Lua/C++
  literals), title/identifier length, state-edge validation.
- Terminal-escape injection: spec titles containing ESC were emitted
  raw into dumped `.ksy` and the HTML report. KSY dump now escapes
  control characters as `\xNN` (and the parser reads them back); the
  HTML report strips controls and ships a Content-Security-Policy.
- Lua codegen field-variable collision: message `a_b` field `c` and
  message `a` field `b_c` both generated `local f_a_b_c`, silently
  shadowing one ProtoField. Names are now disambiguated.
- `verify --trials 0` (or negative) passed Gate 3 vacuously with a
  perfect score. Trials must now be in 1..10000; `--port` is
  range-checked too.
- Unbounded inputs: capture files are streamed in with a 512 MiB cap
  (was `read_bytes()`), plus packet (2M), flow (100k), pcapng
  interface/block, and VLAN-tag caps. Spec files capped at 16 MiB.
  PDU length claims over 64 MiB are rejected at the length field
  instead of after buffering gigabytes.
- HTML report rendering caps: 1000 frames, 4096-byte hex dumps,
  truncated field values/schema/state-graph, with explicit truncation
  notes (20k frames previously produced a 23.7 MB report).

### Fixed (correctness)

- TCP reassembly silently spliced across sequence gaps, presenting
  corrupt framing as valid data. Streams now truncate at the first gap
  (retransmits that fill the gap are still honoured via seq ordering).
- IPv4/IPv6 fragments were misparsed as if they carried an L4 header;
  they are now skipped (no IP reassembly is attempted).

### Performance

- Stream reassembly was quadratic (`bytes(buf)` + `del buf[:n]` per
  frame, plus full spec validation and opcode-map rebuild per frame).
  Offset-based buffer + validate-once: 50k frames 4.30 s → 0.82 s.
  The generated Python `StreamFramer` had the same quadratic bug and
  is fixed the same way.
- Oracle Gate 3 fuzzed *every* captured frame for 100 trials, making
  verify/infer cost trials × capture-size (2k-frame flow: verify
  23.0 s → 0.32 s, infer 20.6 s → 0.38 s; 50k-frame infer now 1.7 s,
  previously >300 s). Gate 3 now samples up to 64 representative
  frames / 1 MiB and synthesizes frames for opcodes the sample missed;
  Gate 1 still checks every frame. Trial chunk sizes scale for large
  sampled streams so chunk counts stay bounded.
- Lua Gate 2 ran two regex searches over the whole Lua source per
  field; now single-pass extraction.
- Inference: bisect timestamp mapping (was quadratic with one turn per
  frame), sampled body-shape inference, capped inferred field count
  (huge fixed bodies get a typed prefix + `payload` remainder).

### Changed

- Specs exceeding the new caps (above) are rejected with a typed error
  naming the cap. This is deliberate: raise the constants in
  `wirespec.models` if a legitimate schema needs more.
- HTML reports render at most 1000 frames by default
  (`generate_html_report(..., max_frames=…)` to change) and say so.
- TCP streams with sequence gaps truncate at the gap (see above).
