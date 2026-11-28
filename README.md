# wirespec

[![CI](https://github.com/lunizura/wirespec/actions/workflows/ci.yml/badge.svg)](https://github.com/lunizura/wirespec/actions/workflows/ci.yml)
![Python 3.10+](https://img.shields.io/badge/python-3.10%2B-blue)
![Dependencies: Zero](https://img.shields.io/badge/runtime%20deps-zero%20stdlib-brightgreen)
![License: MIT](https://img.shields.io/badge/license-MIT-informational)

**Zero-dependency** `.pcap`/`.pcapng` wire-protocol reverse engineer, Kaitai Struct (`.ksy`) compiler, procedural Wireshark `.lua` dissector generator (`dissect_tcp_pdus`), `#pragma once` C++20 `std::span` zero-copy dissector compiler, 3-Gate Stream & Fragmentation Oracle (`0–100`), and standalone dark-mode HTML5 Packet Sequence Waterfall & Byte-Tree Inspector.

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

## License

MIT — Copyright (c) 2026 lunizura.
