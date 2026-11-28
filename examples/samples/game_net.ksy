meta:
  id: game_net
  title: "GameNet Binary Protocol"
  endian: le
  ks-port: 27015
  ks-transport: tcp
  ks-framing: length_prefix
enums:
  opcode:
    0x01: client_hello
    0x02: server_welcome
    0x03: pos_sync
    0x04: ping_ack
seq:
  - id: magic
    contents: [0x57, 0x50]
    ks-role: magic
  - id: payload_len
    type: u2
    ks-role: length
    ks-length-bias: 11
  - id: opcode
    type: u1
    enum: opcode
    ks-role: opcode
  - id: seq
    type: u2
    ks-role: seq
  - id: body
    type:
      switch-on: opcode
      cases:
        0x01: client_hello
        0x02: server_welcome
        0x03: pos_sync
        0x04: ping_ack
  - id: checksum_crc32
    type: u4
    ks-role: crc32
types:
  client_hello:
    ks-direction: c2s
    seq:
      - id: protocol_ver
        type: u4
      - id: name_len
        type: u1
      - id: player_name
        type: str
        encoding: UTF-8
        size: name_len
  server_welcome:
    ks-direction: s2c
    seq:
      - id: session_id
        type: u4
      - id: tick_rate
        type: f4
  pos_sync:
    ks-direction: c2s
    seq:
      - id: x
        type: f4
      - id: y
        type: f4
      - id: z
        type: f4
  ping_ack:
    seq:
      - id: nonce
        type: u4
