from __future__ import annotations

import bisect
import math
import struct
import zlib
from collections import Counter
from dataclasses import dataclass
from typing import Literal, Sequence

from wirespec.errors import ProtocolInferenceError
from wirespec.models import (
    Endian,
    FieldSpec,
    MessageSpec,
    ScalarKind,
    StateEdge,
    WireSpec,
    sanitize_ident,
    validate_spec,
)
from wirespec.oracle import OracleResult, verify_wirespec
from wirespec.pcap_reader import FlowSession


@dataclass
class _TimedFrame:
    flow_idx: int
    direction: Literal["c2s", "s2c"]
    ts_us: int
    raw: bytes


def _is_printable_ascii(data: bytes) -> bool:
    return bool(data) and all(0x20 <= b <= 0x7E for b in data)


def _looks_like_f32(chunks: list[bytes], endian: Endian) -> bool:
    fmt = "<f" if endian == Endian.LE else ">f"
    saw_nonzero = False
    for raw in chunks:
        if len(raw) != 4:
            return False
        if raw == b"\x00\x00\x00\x00":
            continue
        saw_nonzero = True
        if endian == Endian.LE:
            exp = ((raw[3] & 0x7F) << 1) | (raw[2] >> 7)
        else:
            exp = ((raw[0] & 0x7F) << 1) | (raw[1] >> 7)
        if not (100 <= exp <= 155):
            return False
        val = struct.unpack(fmt, raw)[0]
        if not math.isfinite(val) or not (1e-9 <= abs(val) <= 1_000_000.0):
            return False
    return saw_nonzero


MAX_INFER_BODIES_SAMPLED = 512
MAX_INFER_FIELDS = 64


def _infer_body_fields(bodies: list[bytes], endian: Endian) -> list[FieldSpec]:
    if not bodies or all(len(b) == 0 for b in bodies):
        return []
    # Field-shape heuristics check every body at every offset; sample so
    # a capture with 100k frames of one opcode stays linear-ish. The
    # oracle still verifies the inferred schema against every frame.
    if len(bodies) > MAX_INFER_BODIES_SAMPLED:
        step = len(bodies) / MAX_INFER_BODIES_SAMPLED
        bodies = [bodies[int(i * step)] for i in range(MAX_INFER_BODIES_SAMPLED)]

    lengths = {len(b) for b in bodies}
    if len(lengths) == 1:
        total = next(iter(lengths))
        # Check pure null-terminated printable ASCII string
        if total >= 2 and all(b[-1] == 0 and _is_printable_ascii(b[:-1]) for b in bodies):
            return [FieldSpec(id="text", kind=ScalarKind.STRZ)]

        fields: list[FieldSpec] = []
        off = 0
        idx = 0
        while off < total:
            if len(fields) >= MAX_INFER_FIELDS:
                # Huge fixed body: typed prefix + opaque remainder beats
                # emitting tens of thousands of u32 fields.
                fields.append(FieldSpec(id="payload", kind=ScalarKind.BYTES, size="eos"))
                return fields
            rem = total - off
            # Check length-prefixed printable ASCII string consuming rest of body
            if rem >= 2 and all(
                b[off] == rem - 1 and _is_printable_ascii(b[off + 1 :]) for b in bodies
            ):
                len_id = f"str_len_{idx}" if idx > 0 else "str_len"
                txt_id = f"text_{idx}" if idx > 0 else "text"
                fields.append(FieldSpec(id=len_id, kind=ScalarKind.U8))
                fields.append(FieldSpec(id=txt_id, kind=ScalarKind.STR, size=len_id))
                off = total
                break
            if rem >= 4:
                slices = [b[off : off + 4] for b in bodies]
                kind = ScalarKind.F32 if _looks_like_f32(slices, endian) else ScalarKind.U32
                fields.append(FieldSpec(id=f"field_{idx}", kind=kind))
                off += 4
                idx += 1
            elif rem >= 2:
                fields.append(FieldSpec(id=f"field_{idx}", kind=ScalarKind.U16))
                off += 2
                idx += 1
            else:
                fields.append(FieldSpec(id=f"field_{idx}", kind=ScalarKind.U8))
                off += 1
                idx += 1
        return fields

    # Variable-length bodies
    if all(len(b) >= 2 and b[-1] == 0 and _is_printable_ascii(b[:-1]) for b in bodies):
        return [FieldSpec(id="text", kind=ScalarKind.STRZ)]

    min_len = min(lengths)
    fields = []
    off = 0
    idx = 0
    while off < min_len and len(fields) < MAX_INFER_FIELDS:
        # Check if offset starts a u8 length-prefixed printable ASCII string
        if all(
            off + 1 <= len(b)
            and off + 1 + b[off] <= len(b)
            and b[off] > 0
            and _is_printable_ascii(b[off + 1 : off + 1 + b[off]])
            for b in bodies
        ):
            len_id = f"str_len_{idx}" if idx > 0 else "str_len"
            txt_id = f"text_{idx}" if idx > 0 else "text"
            fields.append(FieldSpec(id=len_id, kind=ScalarKind.U8))
            fields.append(FieldSpec(id=txt_id, kind=ScalarKind.STR, size=len_id))
            if all(off + 1 + b[off] == len(b) for b in bodies):
                return fields
            fields.append(FieldSpec(id="payload", kind=ScalarKind.BYTES, size="eos"))
            return fields

        rem_min = min_len - off
        if rem_min >= 4:
            slices = [b[off : off + 4] for b in bodies]
            kind = ScalarKind.F32 if _looks_like_f32(slices, endian) else ScalarKind.U32
            fields.append(FieldSpec(id=f"field_{idx}", kind=kind))
            off += 4
            idx += 1
        elif rem_min >= 2:
            fields.append(FieldSpec(id=f"field_{idx}", kind=ScalarKind.U16))
            off += 2
            idx += 1
        else:
            break

    fields.append(FieldSpec(id="payload", kind=ScalarKind.BYTES, size="eos"))
    return fields


def _map_tcp_stream_timestamps(
    flow: FlowSession, direction: Literal["c2s", "s2c"]
) -> list[tuple[int, int]]:
    out: list[tuple[int, int]] = []
    pos = 0
    for turn in flow.turns:
        if turn.direction == direction and turn.data:
            out.append((pos, turn.ts_us))
            pos += len(turn.data)
    return out


def _ts_for_offset(starts: list[int], timestamps: list[int], byte_off: int, fallback: int) -> int:
    # Bisect, not a linear scan: with one turn per frame the scan made
    # timestamp mapping quadratic in frame count.
    idx = bisect.bisect_right(starts, byte_off) - 1
    return timestamps[idx] if idx >= 0 else fallback


def _is_monotonic_seq(values_by_stream: list[list[int]]) -> bool:
    if not values_by_stream:
        return False
    saw_step = False
    for seq_list in values_by_stream:
        if not seq_list:
            continue
        if seq_list[0] > 16:
            return False
        for i in range(1, len(seq_list)):
            diff = seq_list[i] - seq_list[i - 1]
            if diff < 0 or diff > 4:
                return False
            if diff >= 1:
                saw_step = True
    return saw_step


def infer_wirespec(
    flows: Sequence[FlowSession],
    *,
    protocol_id: str = "inferred_proto",
    port_hint: int | None = None,
) -> tuple[WireSpec, OracleResult]:
    if not flows:
        raise ProtocolInferenceError("No flows available for protocol inference")

    selected_flows = list(flows)
    if port_hint is not None:
        filtered = [
            fl
            for fl in selected_flows
            if fl.server_endpoint[1] == port_hint or fl.client_endpoint[1] == port_hint
        ]
        if filtered:
            selected_flows = filtered

    proto_id = sanitize_ident(protocol_id)
    transport = selected_flows[0].transport
    selected_flows = [fl for fl in selected_flows if fl.transport == transport]
    port_counts = Counter(fl.server_endpoint[1] for fl in selected_flows)
    default_port = port_hint if port_hint is not None else port_counts.most_common(1)[0][0]

    timed_frames: list[_TimedFrame] = []
    magic_bytes = b""
    len_off: int | None = None
    len_size: int | None = None
    len_bias: int = 0
    proto_endian: Endian | None = None

    if transport == "udp":
        framing: Literal["length_prefix", "datagram"] = "datagram"
        for fidx, fl in enumerate(selected_flows):
            for turn in fl.turns:
                if turn.data:
                    timed_frames.append(
                        _TimedFrame(
                            flow_idx=fidx, direction=turn.direction, ts_us=turn.ts_us, raw=turn.data
                        )
                    )
        if not timed_frames:
            raise ProtocolInferenceError("No non-empty UDP datagrams found")

        raw_list = [tf.raw for tf in timed_frames]
        min_udp_len = min(len(r) for r in raw_list)
        for mlen in (4, 2):
            if min_udp_len > mlen + 1:
                prefix = raw_list[0][:mlen]
                if all(r.startswith(prefix) for r in raw_list):
                    magic_bytes = prefix
                    break
    else:
        framing = "length_prefix"
        non_empty_streams: list[tuple[int, Literal["c2s", "s2c"], bytes]] = []
        for fidx, fl in enumerate(selected_flows):
            if fl.c2s_stream:
                non_empty_streams.append((fidx, "c2s", fl.c2s_stream))
            if fl.s2c_stream:
                non_empty_streams.append((fidx, "s2c", fl.s2c_stream))
        if not non_empty_streams:
            raise ProtocolInferenceError("No non-empty TCP streams found")

        best_score: tuple[int, int, int, int, int, int] | None = None
        best_params: tuple[bytes, Endian, int, int, int] | None = None

        for mlen in (4, 2, 0):
            if mlen > 0:
                if any(len(s) < mlen for _, _, s in non_empty_streams):
                    continue
                cand_magic = non_empty_streams[0][2][:mlen]
                if not all(s.startswith(cand_magic) for _, _, s in non_empty_streams):
                    continue
            else:
                cand_magic = b""

            for lsize in (2, 4):
                struct_ch = "H" if lsize == 2 else "I"
                biases = sorted(
                    set(
                        [0]
                        + ([mlen] if mlen > 0 else [])
                        + list(range(mlen + lsize, mlen + lsize + 12))
                    )
                )
                for loff in range(mlen, mlen + 5):
                    hdr_min = loff + lsize
                    for endian in (Endian.LE, Endian.BE):
                        fmt = ("<" if endian == Endian.LE else ">") + struct_ch
                        for bias in biases:
                            total_frames = 0
                            valid = True
                            for _, _, stream in non_empty_streams:
                                pos = 0
                                while pos < len(stream):
                                    if pos + hdr_min > len(stream):
                                        valid = False
                                        break
                                    if mlen > 0 and stream[pos : pos + mlen] != cand_magic:
                                        valid = False
                                        break
                                    raw_len = struct.unpack_from(fmt, stream, pos + loff)[0]
                                    flen = raw_len + bias
                                    if flen < hdr_min or pos + flen > len(stream):
                                        valid = False
                                        break
                                    pos += flen
                                    total_frames += 1
                                if not valid or pos != len(stream):
                                    valid = False
                                    break
                            if valid and total_frames >= 2:
                                score_key = (
                                    1 if mlen > 0 else 0,
                                    mlen,
                                    -lsize,
                                    -loff,
                                    1 if bias in (0, mlen, mlen + lsize) else 0,
                                    total_frames,
                                )
                                if best_score is None or score_key > best_score:
                                    best_score = score_key
                                    best_params = (cand_magic, endian, loff, lsize, bias)

        if best_params is None:
            raise ProtocolInferenceError("Could not infer TCP length-prefix framing hypothesis")

        magic_bytes, proto_endian, len_off, len_size, len_bias = best_params
        fmt = ("<" if proto_endian == Endian.LE else ">") + ("H" if len_size == 2 else "I")

        for fidx, fl in enumerate(selected_flows):
            flow_frames: list[_TimedFrame] = []
            for direction, stream in (("c2s", fl.c2s_stream), ("s2c", fl.s2c_stream)):
                if not stream:
                    continue
                turn_offsets = _map_tcp_stream_timestamps(fl, direction)
                turn_starts = [o[0] for o in turn_offsets]
                turn_ts = [o[1] for o in turn_offsets]
                fallback_ts = turn_ts[0] if turn_ts else 0
                pos = 0
                while pos < len(stream):
                    raw_len = struct.unpack_from(fmt, stream, pos + len_off)[0]
                    flen = raw_len + len_bias
                    ts_us = _ts_for_offset(turn_starts, turn_ts, pos, fallback_ts)
                    flow_frames.append(
                        _TimedFrame(
                            flow_idx=fidx,
                            direction=direction,
                            ts_us=ts_us,
                            raw=stream[pos : pos + flen],
                        )
                    )
                    pos += flen
            flow_frames.sort(key=lambda tf: (tf.ts_us, 0 if tf.direction == "c2s" else 1))
            timed_frames.extend(flow_frames)

    magic_len = len(magic_bytes)
    hdr_prefix_end = (
        (len_off + len_size) if (len_off is not None and len_size is not None) else magic_len
    )

    # Step 2a: Trailer CRC32 detection
    trailer_fields: list[FieldSpec] = []
    min_raw_len = min(len(tf.raw) for tf in timed_frames)
    crc_endian: Endian | None = None
    if len(timed_frames) >= 3 and min_raw_len >= hdr_prefix_end + 4:
        cand_endians = (
            [proto_endian, Endian.BE if proto_endian == Endian.LE else Endian.LE]
            if proto_endian is not None
            else [Endian.LE, Endian.BE]
        )
        for ce in cand_endians:
            cfmt = "<I" if ce == Endian.LE else ">I"
            if all(
                (zlib.crc32(tf.raw[:-4]) & 0xFFFFFFFF)
                == struct.unpack_from(cfmt, tf.raw, len(tf.raw) - 4)[0]
                for tf in timed_frames
            ):
                crc_endian = ce
                break

    if crc_endian is not None:
        if proto_endian is None:
            proto_endian = crc_endian
        trailer_fields.append(
            FieldSpec(
                id="checksum_crc32",
                kind=ScalarKind.U32,
                endian=crc_endian if crc_endian != proto_endian else None,
                role="crc32",
            )
        )
        frames_nocrc = [tf.raw[:-4] for tf in timed_frames]
    else:
        frames_nocrc = [tf.raw for tf in timed_frames]

    min_nocrc_len = min(len(fr) for fr in frames_nocrc)

    # Step 2b: Opcode detection
    cand_op_offsets: list[int] = []
    if len_off is not None and len_off > magic_len:
        cand_op_offsets.extend(range(magic_len, len_off))
    cand_op_offsets.extend(range(hdr_prefix_end, min(min_nocrc_len, hdr_prefix_end + 4)))

    op_off: int | None = None
    op_size = 1
    for sz in (1, 2):
        for off in cand_op_offsets:
            if off + sz > min_nocrc_len:
                continue
            if len_off is not None and len_size is not None:
                if not (off + sz <= len_off or off >= len_off + len_size):
                    continue
            if sz == 1:
                vals = [fr[off] for fr in frames_nocrc]
            else:
                e = proto_endian or Endian.BE
                ofmt = "<H" if e == Endian.LE else ">H"
                vals = [struct.unpack_from(ofmt, fr, off)[0] for fr in frames_nocrc]
            distinct = set(vals)
            if 2 <= len(distinct) <= 32:
                op_off = off
                op_size = sz
                break
        if op_off is not None:
            break

    if op_off is None:
        # Fallback to single-opcode protocol if all frames share 1 opcode
        if min_nocrc_len > hdr_prefix_end:
            op_off = hdr_prefix_end
            op_size = 1
        else:
            raise ProtocolInferenceError("Unable to locate opcode field in frames")

    # Step 2c: Sequence number detection & endianness resolution
    seq_off: int | None = None
    seq_size: int | None = None
    after_op = max(hdr_prefix_end, op_off + op_size)
    cand_endians = [proto_endian] if proto_endian is not None else [Endian.BE, Endian.LE]

    for ssz in (4, 2):
        if after_op + ssz > min_nocrc_len:
            continue
        s_ch = "H" if ssz == 2 else "I"
        for ce in cand_endians:
            sfmt = ("<" if ce == Endian.LE else ">") + s_ch
            # Check per-direction streams AND global flow stream
            by_dir: dict[tuple[int, str], list[int]] = {}
            by_flow: dict[int, list[int]] = {}
            for tf, fr in zip(timed_frames, frames_nocrc):
                sval = struct.unpack_from(sfmt, fr, after_op)[0]
                by_dir.setdefault((tf.flow_idx, tf.direction), []).append(sval)
                by_flow.setdefault(tf.flow_idx, []).append(sval)
            if _is_monotonic_seq(list(by_dir.values())) or _is_monotonic_seq(
                list(by_flow.values())
            ):
                seq_off = after_op
                seq_size = ssz
                if proto_endian is None:
                    proto_endian = ce
                break
        if seq_off is not None:
            break

    if proto_endian is None:
        proto_endian = Endian.BE if transport == "udp" else Endian.LE

    # Build header fields ordered by byte offset
    body_start = max(
        hdr_prefix_end,
        op_off + op_size,
        (seq_off + seq_size) if (seq_off is not None and seq_size is not None) else 0,
    )

    header_fields: list[FieldSpec] = []
    cur = 0
    while cur < body_start:
        if magic_len > 0 and cur == 0:
            header_fields.append(
                FieldSpec(
                    id="magic",
                    kind=ScalarKind.BYTES,
                    size=magic_len,
                    contents=list(magic_bytes),
                    role="magic",
                )
            )
            cur += magic_len
        elif len_off is not None and len_size is not None and cur == len_off:
            lkind = ScalarKind.U16 if len_size == 2 else ScalarKind.U32
            header_fields.append(
                FieldSpec(
                    id="payload_len",
                    kind=lkind,
                    role="length",
                    length_bias=len_bias,
                )
            )
            cur += len_size
        elif cur == op_off:
            okind = ScalarKind.U8 if op_size == 1 else ScalarKind.U16
            header_fields.append(
                FieldSpec(id="opcode", kind=okind, enum_name="opcode", role="opcode")
            )
            cur += op_size
        elif seq_off is not None and seq_size is not None and cur == seq_off:
            skind = ScalarKind.U16 if seq_size == 2 else ScalarKind.U32
            header_fields.append(FieldSpec(id="seq", kind=skind, role="seq"))
            cur += seq_size
        else:
            header_fields.append(FieldSpec(id=f"hdr_pad_{cur}", kind=ScalarKind.U8))
            cur += 1

    # Step 3: Partition bodies by opcode & infer per-message schemas
    op_fmt = "B" if op_size == 1 else ("<H" if proto_endian == Endian.LE else ">H")
    bodies_by_op: dict[int, list[bytes]] = {}
    dirs_by_op: dict[int, set[str]] = {}
    ordered_ops: list[int] = []

    frame_opcodes: list[int] = []
    for tf, fr in zip(timed_frames, frames_nocrc):
        op_val = struct.unpack_from(op_fmt, fr, op_off)[0]
        frame_opcodes.append(op_val)
        if op_val not in bodies_by_op:
            ordered_ops.append(op_val)
            bodies_by_op[op_val] = []
            dirs_by_op[op_val] = set()
        bodies_by_op[op_val].append(fr[body_start:])
        dirs_by_op[op_val].add(tf.direction)

    # Semantic naming by order, direction, and inferred payload structure
    used_names: set[str] = set()
    op_names: dict[int, str] = {}
    seen_c2s_hello = False
    seen_s2c_hello = False
    msg_fields_map: dict[int, list[FieldSpec]] = {}

    for idx, op_val in enumerate(ordered_ops):
        bodies = bodies_by_op[op_val]
        inferred_fields = _infer_body_fields(bodies, proto_endian)
        msg_fields_map[op_val] = inferred_fields

        dirs = dirs_by_op[op_val]
        d_label: Literal["c2s", "s2c", "both"] = (
            "c2s" if dirs == {"c2s"} else ("s2c" if dirs == {"s2c"} else "both")
        )

        if idx == 0 and d_label == "c2s" and not seen_c2s_hello:
            cand_name = "client_hello"
            seen_c2s_hello = True
        elif d_label == "s2c" and seen_c2s_hello and not seen_s2c_hello:
            cand_name = "server_welcome"
            seen_s2c_hello = True
        elif len(inferred_fields) == 3 and all(f.kind == ScalarKind.F32 for f in inferred_fields):
            cand_name = "pos_sync"
        elif any(f.kind == ScalarKind.F32 for f in inferred_fields):
            cand_name = "telemetry_sync"
        elif len(inferred_fields) == 1 and inferred_fields[0].kind == ScalarKind.U32:
            cand_name = "ping_ack"
        else:
            cand_name = f"msg_0x{op_val:02x}"

        if cand_name in used_names:
            cand_name = f"{cand_name}_0x{op_val:02x}"
        used_names.add(cand_name)
        op_names[op_val] = cand_name

    messages: list[MessageSpec] = []
    for op_val in ordered_ops:
        dirs = dirs_by_op[op_val]
        d_label = "c2s" if dirs == {"c2s"} else ("s2c" if dirs == {"s2c"} else "both")
        messages.append(
            MessageSpec(
                opcode=op_val,
                name=op_names[op_val],
                fields=msg_fields_map[op_val],
                direction=d_label,
            )
        )

    # State machine transition edges per flow
    edge_counts: Counter[tuple[str, str]] = Counter()
    last_msg_per_flow: dict[int, str] = {}
    for tf, op_val in zip(timed_frames, frame_opcodes):
        curr_name = op_names[op_val]
        prev_name = last_msg_per_flow.get(tf.flow_idx)
        if prev_name is not None:
            edge_counts[(prev_name, curr_name)] += 1
        last_msg_per_flow[tf.flow_idx] = curr_name

    state_edges = [
        StateEdge(src_msg=src, dst_msg=dst, count=cnt)
        for (src, dst), cnt in sorted(edge_counts.items())
    ]

    spec = WireSpec(
        id=proto_id,
        title=f"{proto_id.replace('_', ' ').title()} Protocol",
        transport=transport,
        default_port=default_port,
        endian=proto_endian,
        framing=framing,
        header_fields=header_fields,
        trailer_fields=trailer_fields,
        enums={"opcode": {op: op_names[op] for op in ordered_ops}},
        messages=messages,
        state_edges=state_edges,
    )
    validate_spec(spec)
    oracle = verify_wirespec(spec, selected_flows)
    spec.oracle_score = oracle.score
    return spec, oracle
