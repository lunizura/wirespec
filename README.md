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

## Part of the Binary, Reverse Engineering & 3D Toolkit

| Tool | Focus | Live Demo |
| :--- | :--- | :---: |
| [`glbdiff`](https://github.com/lunizura/glbdiff) | Semantic diff, CI budget gate & 3D HTML5 inspector for glTF/GLB assets | [Live Demo](https://lunizura.github.io/glbdiff/) |
| [`patchradar`](https://github.com/lunizura/patchradar) | PE32+/ELF64 semantic binary patch differ, 1-day CVE triage & SARIF gate | [Live Demo](https://lunizura.github.io/patchradar/) |
| **`wirespec`** | PCAP/PCAPNG protocol RE -> Wireshark Lua, Kaitai `.ksy` & C++20 dissectors | [Live Demo](https://lunizura.github.io/wirespec/) |
| [`codecforge`](https://github.com/lunizura/codecforge) | Infer unknown binary formats -> round-trip-verified Python/C++20/Kaitai codecs | [Live Demo](https://lunizura.github.io/codecforge/) |
| [`dllshim`](https://github.com/lunizura/dllshim) | NONAME/DATA-safe x64 Windows proxy DLLs & Win64 C++20 live JSONL API tracers | [Live Demo](https://lunizura.github.io/dllshim/) |
| [`structforge`](https://github.com/lunizura/structforge) | PE64/ELF64 RTTI & VTable harvester, heap-dump struct recovery & C++20 SDKs | [Live Demo](https://lunizura.github.io/structforge/) |
| [`sigforge`](https://github.com/lunizura/sigforge) | Compiler-resilient x86-64 AOB signature synthesis & AVX2 C++20 scanners | [Live Demo](https://lunizura.github.io/sigforge/) |
