# wirespec

[![CI](https://github.com/lunizura/wirespec/actions/workflows/ci.yml/badge.svg)](https://github.com/lunizura/wirespec/actions/workflows/ci.yml)
[![Live Demo](https://img.shields.io/badge/Live%20Demo-HTML5%20Inspector-38bdf8)](https://lunizura.github.io/wirespec/)
![Python 3.10+](https://img.shields.io/badge/python-3.10%2B-blue)
![Dependencies: Zero](https://img.shields.io/badge/runtime%20deps-zero%20stdlib-brightgreen)
![License: MIT](https://img.shields.io/badge/license-MIT-informational)

**Zero-dependency** `.pcap`/`.pcapng` wire-protocol reverse engineer, Kaitai Struct (`.ksy`) compiler, procedural Wireshark `.lua` dissector generator (`dissect_tcp_pdus`), `#pragma once` C++20 `std::span` zero-copy dissector compiler, 3-Gate Stream & Fragmentation Oracle (`0–100`), and standalone dark-mode HTML5 Packet Sequence Waterfall & Byte-Tree Inspector.

**[Launch Live Interactive HTML5 Demo ->](https://lunizura.github.io/wirespec/)**

<p align="center">
  <a href="https://lunizura.github.io/wirespec/">
    <img src="docs/preview.png" alt="wirespec Interactive HTML5 Inspector" width="100%">
  </a>
</p>

## Architecture

```text
  .pcap / .pcapng ──► pcap_reader (TCP seq dedup + IPv4 trailer clamp)
                              │
                              ▼
                        infer.py (magic, length_bias, CRC32, opcodes, state edges)
                              │
  .ksy schema ──────► ksy_parser ──► WireSpec IR ──► oracle.py (3-Gate, 100-trial TCP fuzzer)
                                          │
          ┌───────────────┬───────────────┼───────────────┐
          ▼               ▼               ▼               ▼
   Wireshark .lua    C++20 .hpp      Python Codec    HTML5 Inspector
  (dissect_tcp_pdus) (std::span)    (StreamFramer)  (SVG + Byte-Tree)
```

## Installation

```bash
pip install git+https://github.com/lunizura/wirespec.git
# Or install from a local clone:
pip install -e .
```

## Quickstart

### 1. Generate demo captures (`game_net.pcapng`, `iot_sensor.pcap`, `game_net.ksy`)

```bash
python examples/generate_demo_captures.py
```

### 2. Inspect & Reverse-Engineer a `.pcapng` Capture

```bash
wirespec pcap-info examples/samples/game_net.pcapng

wirespec infer examples/samples/game_net.pcapng \
  --id game_net \
  -o game_net.spec.json

wirespec verify game_net.spec.json \
  --pcap examples/samples/game_net.pcapng
```

### 3. Compile `.ksy` or Inferred `.json` to Wireshark Lua, C++20, or Python

```bash
wirespec compile examples/samples/game_net.ksy \
  --lang wireshark-lua \
  -o game_net.lua

wirespec compile examples/samples/game_net.ksy \
  --lang cpp \
  -o game_net.hpp

wirespec compile examples/samples/game_net.ksy \
  --lang python \
  -o game_net_codec.py
```

### 4. Generate Dark-Mode HTML5 Packet Waterfall & State-Machine Inspector

```bash
wirespec inspect examples/samples/game_net.pcapng \
  --spec examples/samples/game_net.ksy \
  -o game_net_report.html
```

### 5. Dissect Frames to JSON Lines

```bash
wirespec dissect examples/samples/game_net.pcapng \
  --spec examples/samples/game_net.ksy \
  --limit 100
# {"index": 1, "ts_us": 1002000, "direction": "c2s", "src": "192.168.1.50:51420",
#  "dst": "10.0.0.10:27015", "length": 24, "opcode": 1, "message": "client_hello",
#  "fields": {"header.magic": "0x5750", ..., "client_hello.player_name": "lunizura", ...}}
```

Frames that fail dissection are emitted as `{"error": ...}` rows and the
exit code is 1 if any frame errored, so `dissect` drops straight into
`jq`/CI pipelines.

## Hardening & limits

Captures and specs are treated as untrusted input (see `CHANGELOG.md`
for the 0.2.0 audit). Defaults: 512 MiB capture cap (streamed in, never
`read_bytes()` on an unbounded file), 2M packets / 100k flows, 16 MiB
spec cap, 64 MiB max PDU, 64-level `.ksy` nesting cap, HTML reports
render at most 1000 frames with truncation notes. TCP streams truncate
at the first sequence gap instead of splicing across missing bytes, and
IP fragments are skipped rather than misparsed. The reader handles
Ethernet (incl. VLAN), raw IP, loopback, Linux cooked (SLL/SLL2),
IPv4/IPv6 (incl. extension headers), classic pcap (µs/ns, LE/BE), and
pcapng (EPB/SPB, `if_tsresol`).

## Running tests

```bash
pip install -e ".[dev]"
pytest
```

## License

MIT — Copyright (c) 2026 lunizura.

---

## Related tools by lunizura

Part of a small ecosystem of free, open-source tools — if this one helped, these might too:

| Tool | What it does | Demo |
| :--- | :--- | :---: |
| [binscope](https://github.com/lunizura/binscope) | Zero-dependency binary triage: PE/ELF/Mach-O/Wasm/DEX parsing, entropy, strings, diffing, YARA-lite, HTML reports | — |
| [patchradar](https://github.com/lunizura/patchradar) | Semantic PE/ELF patch differ for spotting silent security fixes between builds | [Live](https://lunizura.github.io/patchradar/) |
| [sigforge](https://github.com/lunizura/sigforge) | Synthesises x86-64 AOB signatures that survive recompiles, with generated C++20 scanners | [Live](https://lunizura.github.io/sigforge/) |
| [structforge](https://github.com/lunizura/structforge) | Recovers C++ class/struct layouts from RTTI, vtables and heap dumps | [Live](https://lunizura.github.io/structforge/) |
| [codecforge](https://github.com/lunizura/codecforge) | Infers unknown binary formats from samples and generates round-trip-verified codecs | [Live](https://lunizura.github.io/codecforge/) |
| **wirespec** | Reverse-engineers wire protocols from pcap captures into Wireshark/Kaitai/C++ dissectors | [Live](https://lunizura.github.io/wirespec/) |
| [dllshim](https://github.com/lunizura/dllshim) | Generates proxy DLLs and live API tracers for x64 Windows binaries | [Live](https://lunizura.github.io/dllshim/) |
| [glbdiff](https://github.com/lunizura/glbdiff) | Semantic diff and CI budget gate for glTF/GLB 3D assets | [Live](https://lunizura.github.io/glbdiff/) |

Also by lunizura: [stardew-save-studio](https://github.com/lunizura/stardew-save-studio) (in-browser Stardew Valley save editor) and [gachaforge](https://github.com/lunizura/gachaforge) (gacha pity simulator, [live](https://lunizura.github.io/gachaforge/)).
