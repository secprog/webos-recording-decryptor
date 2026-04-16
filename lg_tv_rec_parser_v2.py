#!/usr/bin/env python3
"""
LG TV recording metadata/index parser with optional STR decryption and joining.

Targets these sidecar formats:
- *.IDX : frame index / seek index
- *DIF  : recording descriptor
- *NPI  : embedded JSON program metadata
- *SNF  : embedded JSON synopsis
- *PIF  : recording manifest / segment references

STR handling:
- Detect 188-byte TS vs 192-byte TTS layout in each STR file
- Decrypt scrambled payloads using AES-128 key from 'dvr'
- Write per-segment decrypted outputs (.ts or .m2ts)
- Optionally concatenate decrypted segments into one full output file (PIF order)

Correlation support:
- Optionally correlate IDX offsets against decrypted TS/TTS outputs to validate
  packet-sync alignment

IDX notes:
- IDX is a sequence of 32-byte little-endian records (8 x uint32)
- record kind 3 = I-frame access unit
- record kind 4 = P-frame access unit
- record kind 8 = B-frame access unit
- record kind 64 = coarse seek/checkpoint record (exact playback semantics still not fully pinned down)
- frame/checkpoint offsets are 192-byte aligned byte offsets within segment payload
"""
from __future__ import annotations

import argparse
import json
import pathlib
import re
import shutil
import struct
import sys
from collections import Counter
from dataclasses import dataclass, asdict
from typing import Any, Dict, List, Optional, Tuple

IDX_RECORD_SIZE = 32
IDX_KIND_MAP = {
    3: "I",
    4: "P",
    8: "B",
    64: "CHECKPOINT",
}
WINDOWS_RESERVED_FILENAMES = {
    "CON", "PRN", "AUX", "NUL",
    "COM1", "COM2", "COM3", "COM4", "COM5", "COM6", "COM7", "COM8", "COM9",
    "LPT1", "LPT2", "LPT3", "LPT4", "LPT5", "LPT6", "LPT7", "LPT8", "LPT9",
}


@dataclass
class IdxRecord:
    entry_index: int
    mirror_index: int
    sequence_x2: int
    kind_raw: int
    offset_bytes: int
    reserved_5: int
    reserved_6: int
    reserved_7: int

    @property
    def kind_name(self) -> str:
        return IDX_KIND_MAP.get(self.kind_raw, f"UNKNOWN_{self.kind_raw}")

    @property
    def is_frame(self) -> bool:
        return self.kind_raw in (3, 4, 8)

    @property
    def is_checkpoint(self) -> bool:
        return self.kind_raw == 64

    @property
    def packet_index_192(self) -> int:
        return self.offset_bytes // 192

    def to_dict(self) -> Dict[str, Any]:
        d = asdict(self)
        d["kind_name"] = self.kind_name
        d["is_frame"] = self.is_frame
        d["is_checkpoint"] = self.is_checkpoint
        d["packet_index_192"] = self.packet_index_192
        return d


@dataclass
class IdxSummary:
    file: str
    size_bytes: int
    record_count: int
    frame_count: int
    checkpoint_count: int
    frame_type_counts: Dict[str, int]
    first_entry_index: Optional[int]
    last_entry_index: Optional[int]
    first_frame_entry_index: Optional[int]
    last_frame_entry_index: Optional[int]
    first_frame_offset: Optional[int]
    last_frame_offset: Optional[int]
    duration_estimate_seconds: Optional[float]
    duration_estimate_hms: Optional[str]
    anomalies: List[str]
    gop_count: int
    gop_min_frames: Optional[int]
    gop_max_frames: Optional[int]
    gop_avg_frames: Optional[float]


def hms_from_seconds(seconds: float) -> str:
    whole = int(round(seconds))
    h = whole // 3600
    m = (whole % 3600) // 60
    s = whole % 60
    return f"{h:02d}:{m:02d}:{s:02d}"


def read_file(path: pathlib.Path) -> bytes:
    with path.open("rb") as f:
        return f.read()


def sanitize_filename_component(name: str, fallback: str = "recording", max_len: int = 120) -> str:
    # Keep Unicode letters where possible, but strip characters invalid on Windows and POSIX separators.
    cleaned = re.sub(r'[<>:"/\\|?*\x00-\x1f]+', "_", name or "")
    cleaned = re.sub(r"\s+", " ", cleaned).strip().rstrip(" .")
    cleaned = re.sub(r"_+", "_", cleaned)
    if not cleaned:
        cleaned = fallback
    if cleaned.upper() in WINDOWS_RESERVED_FILENAMES:
        cleaned = f"{cleaned}_recording"
    if len(cleaned) > max_len:
        cleaned = cleaned[:max_len].rstrip(" .")
    if not cleaned:
        cleaned = fallback
    return cleaned


def _clean_title_candidate(value: Any) -> Optional[str]:
    if not isinstance(value, str):
        return None
    text = value.strip()
    if not text:
        return None
    if sum(ch.isalpha() for ch in text) < 2:
        return None
    return text


def pick_program_title(
    dif_entries: List[Dict[str, Any]],
) -> Optional[str]:
    for dif in dif_entries:
        title = _clean_title_candidate(dif.get("title"))
        if title:
            return title

    return None


def resolve_join_output_path(
    decrypt_str_dir: pathlib.Path,
    title: str,
    segment_order: List[str],
    decrypted_by_stem: Dict[str, pathlib.Path],
) -> pathlib.Path:
    # Infer joined extension from first decrypted segment in order.
    ext = ".m2ts"
    for stem in segment_order:
        seg_path = decrypted_by_stem.get(stem)
        if seg_path and seg_path.suffix:
            ext = seg_path.suffix
            break

    safe_title = sanitize_filename_component(title)
    return decrypt_str_dir / f"{safe_title}{ext}"


def load_dvr_key(path: pathlib.Path) -> Tuple[bytes, str]:
    """
    Load DVR AES-128 key from disk.

    Supported formats:
    - raw 16-byte binary key
    - 32-character ASCII hex key (common on some LG dumps)
    """
    raw = read_file(path)
    trimmed = raw.strip()

    if len(raw) == 16:
        return raw, "raw16"

    if len(trimmed) == 32:
        try:
            text = trimmed.decode("ascii")
            if re.fullmatch(r"[0-9a-fA-F]{32}", text):
                return bytes.fromhex(text), "hex32_ascii"
        except Exception:
            pass

    if len(raw) >= 16:
        return raw[:16], "fallback_first16"

    raise ValueError(f"dvr key file '{path}' is too short ({len(raw)} bytes), expected 16-byte raw key or 32-char hex key")


def printable_ascii_strings(data: bytes, min_len: int = 4) -> List[str]:
    out = []
    for m in re.finditer(rb"[\x20-\x7e]{%d,}" % min_len, data):
        try:
            out.append(m.group().decode("utf-8", "replace"))
        except Exception:
            pass
    return out


def extract_first_ascii_match(data: bytes, pattern: bytes) -> Optional[str]:
    m = re.search(pattern, data)
    if not m:
        return None
    return m.group().decode("utf-8", "replace")


def balanced_json_objects_from_blob(data: bytes) -> List[Dict[str, Any]]:
    results: List[Dict[str, Any]] = []
    start = None
    depth = 0
    in_string = False
    escape = False
    for i, b in enumerate(data):
        ch = chr(b)
        if start is None:
            if ch == "{":
                start = i
                depth = 1
                in_string = False
                escape = False
            continue

        if in_string:
            if escape:
                escape = False
            elif ch == "\\":
                escape = True
            elif ch == '"':
                in_string = False
            continue

        if ch == '"':
            in_string = True
        elif ch == "{":
            depth += 1
        elif ch == "}":
            depth -= 1
            if depth == 0:
                blob = data[start : i + 1]
                try:
                    results.append(json.loads(blob.decode("utf-8")))
                except Exception:
                    pass
                start = None
    return results


def parse_dif(path: pathlib.Path) -> Dict[str, Any]:
    data = read_file(path)
    magic = data[4:20].decode("ascii", "replace") if len(data) >= 20 else None
    title = extract_first_ascii_match(data, rb"[A-Za-z0-9 !\-\.:_\(\)/'\+,&]{8,}")
    timestamp = extract_first_ascii_match(data, rb"20\d{12}")
    service = extract_first_ascii_match(data, rb"\d+\s+DTV\s+[A-Za-z0-9 !\-\.:_\(\)/'\+,&]{3,}")
    all_strings = printable_ascii_strings(data, min_len=6)
    # Prefer title-like strings that are not the file-format magic.
    title_candidates = [s for s in all_strings if s != magic and "DIF" not in s and not re.fullmatch(r"20\d{12}", s) and sum(ch.isalpha() for ch in s) >= 3]
    return {
        "file": path.name,
        "format_magic": magic,
        "title": title_candidates[0] if title_candidates else title,
        "timestamp_raw": timestamp,
        "service_name": service,
        "ascii_strings": title_candidates,
        "size_bytes": len(data),
    }


def parse_npi(path: pathlib.Path) -> Dict[str, Any]:
    data = read_file(path)
    objects = balanced_json_objects_from_blob(data)
    return {
        "file": path.name,
        "size_bytes": len(data),
        "entry_count": len(objects),
        "entries": objects,
    }


def parse_snf(path: pathlib.Path) -> Dict[str, Any]:
    data = read_file(path)
    magic = data[:12].decode("ascii", "replace") if len(data) >= 12 else None
    objects = balanced_json_objects_from_blob(data)
    description = None
    if objects and isinstance(objects[0], dict):
        description = objects[0].get("description")
    return {
        "file": path.name,
        "format_magic": magic,
        "size_bytes": len(data),
        "entries": objects,
        "description": description,
    }


def parse_pif(path: pathlib.Path) -> Dict[str, Any]:
    data = read_file(path)
    strings = printable_ascii_strings(data, min_len=4)
    rec_refs = sorted(set(re.findall(rb"[0-9a-fA-F]{8}REC/[0-9a-fA-F]{16}(?:STR|IDX)", data)))
    rec_ref_strings = [x.decode("ascii") for x in rec_refs]

    titles = []
    channels = []
    for s in strings:
        if "/" in s and (s.endswith("STR") or s.endswith("IDX")):
            continue
        if len(s) > 8 and any(ch.isalpha() for ch in s):
            if "Cartoonito" in s or "DTV" in s:
                channels.append(s)
            elif s not in titles:
                titles.append(s)

    # Group references by 16-hex segment stem.
    segment_map: Dict[str, Dict[str, Optional[str]]] = {}
    for ref in rec_ref_strings:
        m = re.search(r"([0-9a-fA-F]{16})(STR|IDX)$", ref)
        if not m:
            continue
        stem = m.group(1)
        ext = m.group(2)
        bucket = segment_map.setdefault(stem, {"stem": stem, "str_ref": None, "idx_ref": None})
        bucket[f"{ext.lower()}_ref"] = ref

    return {
        "file": path.name,
        "size_bytes": len(data),
        "titles": titles,
        "channels": channels,
        "segment_references": [segment_map[k] for k in sorted(segment_map)],
        "all_rec_references": rec_ref_strings,
    }


def parse_idx_records(path: pathlib.Path) -> List[IdxRecord]:
    data = read_file(path)
    if len(data) % IDX_RECORD_SIZE != 0:
        raise ValueError(f"{path.name}: size {len(data)} is not a multiple of {IDX_RECORD_SIZE}")
    records: List[IdxRecord] = []
    for off in range(0, len(data), IDX_RECORD_SIZE):
        a, b, c, d, e, f, g, h = struct.unpack_from("<8I", data, off)
        records.append(IdxRecord(a, b, c, d, e, f, g, h))
    return records


def summarize_idx(path: pathlib.Path, fps: Optional[float]) -> Tuple[IdxSummary, List[IdxRecord]]:
    records = parse_idx_records(path)
    frames = [r for r in records if r.is_frame]
    checkpoints = [r for r in records if r.is_checkpoint]
    anomalies: List[str] = []

    if any(r.mirror_index != r.entry_index for r in records):
        anomalies.append("mirror_index differs from entry_index in at least one record")
    if any((r.reserved_5, r.reserved_6, r.reserved_7) != (0, 0, 0) for r in records):
        anomalies.append("reserved trailing fields are non-zero in at least one record")
    if any(r.offset_bytes % 192 != 0 for r in records):
        anomalies.append("one or more offsets are not 192-byte aligned")

    frame_counts = Counter(r.kind_name for r in frames)

    # GOP size estimate from I-frame spacing in display-order frame stream.
    frame_types = [r.kind_name for r in frames]
    i_positions = [i for i, kind in enumerate(frame_types) if kind == "I"]
    gop_sizes = [b - a for a, b in zip(i_positions, i_positions[1:])]

    if records and records[0].is_frame:
        anomalies.append("segment starts with frame records before the first checkpoint record")
    if records and records[-1].is_checkpoint:
        anomalies.append("segment ends on a checkpoint record")
    if records and not any(r.kind_raw == 3 for r in records):
        anomalies.append("no I-frame records present")

    duration_seconds = (len(frames) / fps) if fps and fps > 0 else None
    summary = IdxSummary(
        file=path.name,
        size_bytes=path.stat().st_size,
        record_count=len(records),
        frame_count=len(frames),
        checkpoint_count=len(checkpoints),
        frame_type_counts={k: frame_counts.get(k, 0) for k in ("I", "P", "B")},
        first_entry_index=records[0].entry_index if records else None,
        last_entry_index=records[-1].entry_index if records else None,
        first_frame_entry_index=frames[0].entry_index if frames else None,
        last_frame_entry_index=frames[-1].entry_index if frames else None,
        first_frame_offset=frames[0].offset_bytes if frames else None,
        last_frame_offset=frames[-1].offset_bytes if frames else None,
        duration_estimate_seconds=round(duration_seconds, 3) if duration_seconds is not None else None,
        duration_estimate_hms=hms_from_seconds(duration_seconds) if duration_seconds is not None else None,
        anomalies=anomalies,
        gop_count=len(i_positions),
        gop_min_frames=min(gop_sizes) if gop_sizes else None,
        gop_max_frames=max(gop_sizes) if gop_sizes else None,
        gop_avg_frames=round(sum(gop_sizes) / len(gop_sizes), 3) if gop_sizes else None,
    )
    return summary, records


def detect_ts_layout(path: pathlib.Path, sample_packets: int = 400) -> Tuple[int, int, str]:
    max_packet_size = 192
    sample_size = max_packet_size * sample_packets
    with path.open("rb") as f:
        sample = f.read(sample_size)

    if not sample:
        raise ValueError(f"{path.name}: empty STR file")

    candidates = [
        (188, 0, "188-byte TS"),
        (192, 4, "192-byte TTS"),
    ]

    best: Optional[Tuple[float, int, int, str]] = None
    for packet_size, sync_offset, label in candidates:
        if len(sample) <= sync_offset:
            continue

        total = 0
        matched = 0
        for off in range(sync_offset, len(sample), packet_size):
            total += 1
            if sample[off] == 0x47:
                matched += 1

        if total == 0:
            continue
        ratio = matched / total
        if best is None or ratio > best[0]:
            best = (ratio, packet_size, sync_offset, label)

    if best is None or best[0] < 0.6:
        raise ValueError(f"{path.name}: unable to detect TS/TTS packet layout")

    return best[1], best[2], best[3]


def ts_payload_offset(packet: bytes, sync_offset: int) -> Optional[int]:
    header_start = sync_offset
    if len(packet) < header_start + 4:
        return None

    afc = (packet[header_start + 3] >> 4) & 0x03
    if afc == 1:
        payload_start = header_start + 4
    elif afc == 3:
        if len(packet) < header_start + 5:
            return None
        adaptation_len = packet[header_start + 4]
        payload_start = header_start + 5 + adaptation_len
    else:
        return None

    if payload_start >= len(packet):
        return None
    return payload_start


def scan_encrypted_ts_pids(str_path: pathlib.Path, packet_size: int, sync_offset: int) -> Dict[str, Any]:
    encrypted_pid_counts: Counter[int] = Counter()
    total_packets = 0
    scrambled_packets = 0
    invalid_sync_packets = 0
    trailing_bytes = 0

    with str_path.open("rb") as f:
        while True:
            packet = f.read(packet_size)
            if not packet:
                break
            if len(packet) != packet_size:
                trailing_bytes += len(packet)
                break

            total_packets += 1
            if packet[sync_offset] != 0x47:
                invalid_sync_packets += 1
                continue

            pid = ((packet[sync_offset + 1] & 0x1F) << 8) | packet[sync_offset + 2]
            tsc = (packet[sync_offset + 3] >> 6) & 0x03
            if tsc:
                encrypted_pid_counts[pid] += 1
                scrambled_packets += 1

    encrypted_pids = sorted(encrypted_pid_counts.keys())
    return {
        "encrypted_pids": encrypted_pids,
        "encrypted_pid_counts": {f"0x{pid:04X}": encrypted_pid_counts[pid] for pid in encrypted_pids},
        "total_packets": total_packets,
        "scrambled_packets": scrambled_packets,
        "invalid_sync_packets": invalid_sync_packets,
        "trailing_bytes": trailing_bytes,
    }


def decrypt_str_file(str_path: pathlib.Path, key: bytes, out_path: pathlib.Path) -> Dict[str, Any]:
    try:
        from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
        from cryptography.hazmat.backends import default_backend
    except ImportError:
        print("error: 'cryptography' library is required to decrypt STR files.", file=sys.stderr)
        print("Install it with: pip install cryptography", file=sys.stderr)
        sys.exit(1)

    packet_size, sync_offset, layout = detect_ts_layout(str_path)
    scan_meta = scan_encrypted_ts_pids(str_path, packet_size, sync_offset)
    encrypted_pids = set(scan_meta["encrypted_pids"])

    if not encrypted_pids:
        with str_path.open("rb") as f_in, out_path.open("wb") as f_out:
            shutil.copyfileobj(f_in, f_out)
        return {
            "ts_layout": layout,
            "packet_size": packet_size,
            "sync_offset": sync_offset,
            "encrypted_pid_count": 0,
            "encrypted_pids": [],
            "encrypted_pid_packet_counts": {},
            "packets_scanned": scan_meta["total_packets"],
            "scrambled_packets_found": 0,
            "decrypted_packets": 0,
            "decrypted_payload_bytes": 0,
            "invalid_sync_packets": scan_meta["invalid_sync_packets"],
            "trailing_bytes": scan_meta["trailing_bytes"],
            "note": "No scrambled TS packets found. Copied input unchanged.",
        }

    cipher = Cipher(algorithms.AES(key), modes.ECB(), backend=default_backend())
    decryptor = cipher.decryptor()

    processed_packets = 0
    decrypted_packets = 0
    decrypted_payload_bytes = 0
    invalid_sync_packets_pass2 = 0
    trailing_bytes_pass2 = 0

    with str_path.open("rb") as f_in, out_path.open("wb") as f_out:
        while True:
            packet = f_in.read(packet_size)
            if not packet:
                break
            if len(packet) != packet_size:
                trailing_bytes_pass2 += len(packet)
                f_out.write(packet)
                break

            processed_packets += 1
            if packet[sync_offset] != 0x47:
                invalid_sync_packets_pass2 += 1
                f_out.write(packet)
                continue

            mutable_packet = bytearray(packet)
            pid = ((mutable_packet[sync_offset + 1] & 0x1F) << 8) | mutable_packet[sync_offset + 2]
            tsc = (mutable_packet[sync_offset + 3] >> 6) & 0x03
            if pid in encrypted_pids and tsc:
                payload_start = ts_payload_offset(mutable_packet, sync_offset)
                if payload_start is not None:
                    payload_len = packet_size - payload_start
                    decrypt_len = payload_len - (payload_len % 16)
                    if decrypt_len > 0:
                        payload = bytes(mutable_packet[payload_start : payload_start + decrypt_len])
                        mutable_packet[payload_start : payload_start + decrypt_len] = decryptor.update(payload)
                        decrypted_packets += 1
                        decrypted_payload_bytes += decrypt_len
                # Some scrambled packets do not expose a decryptable AES block
                # (for example, adaptation-only or short payload packets). Even
                # then, clear TSC bits so output is marked as descrambled.
                mutable_packet[sync_offset + 3] &= 0x3F

            f_out.write(mutable_packet)

        decryptor.finalize()

    return {
        "ts_layout": layout,
        "packet_size": packet_size,
        "sync_offset": sync_offset,
        "encrypted_pid_count": len(scan_meta["encrypted_pids"]),
        "encrypted_pids": [f"0x{pid:04X}" for pid in scan_meta["encrypted_pids"]],
        "encrypted_pid_packet_counts": scan_meta["encrypted_pid_counts"],
        "packets_scanned": scan_meta["total_packets"],
        "packets_processed": processed_packets,
        "scrambled_packets_found": scan_meta["scrambled_packets"],
        "decrypted_packets": decrypted_packets,
        "decrypted_payload_bytes": decrypted_payload_bytes,
        "invalid_sync_packets": scan_meta["invalid_sync_packets"] + invalid_sync_packets_pass2,
        "trailing_bytes": scan_meta["trailing_bytes"] + trailing_bytes_pass2,
    }


def correlate_idx_to_ts(idx_records: List[IdxRecord], ts_path: pathlib.Path) -> Dict[str, Any]:
    frames = [r for r in idx_records if r.is_frame]
    if not frames:
        return {"matched": False, "reason": "no frames available for correlation"}

    matches = []
    mismatches = 0
    
    try:
        with ts_path.open("rb") as f:
            for rec in frames[:50]:  # sample the first 50 frames
                f.seek(rec.offset_bytes)
                packet = f.read(192)
                if len(packet) < 192:
                    mismatches += 1
                    continue
                
                # In 192-byte TTS, TS sync (0x47) is at byte 4. Let's check.
                # In standard 188-byte TS, it's at byte 0.
                tts_sync = (packet[4] == 0x47)
                ts_sync = (packet[0] == 0x47)
                
                if tts_sync or ts_sync:
                    # found a packet sync right at the IDX offset!
                    # Next, peek inside the packet if we can (pusi, adaptation field offsets, etc.)
                    # For a simple correlation, finding sync byte at offset is enough.
                    matches.append({
                        "entry_index": rec.entry_index,
                        "kind": rec.kind_name,
                        "idx_offset": rec.offset_bytes,
                        "sync_found": True,
                        "format": "192-byte TTS" if tts_sync else "188-byte TS",
                    })
                else:
                    # Sometimes the offset points slightly off, or it's a completely different TS.
                    mismatches += 1
    except OSError as e:
        return {"matched": False, "reason": f"file read error: {e}"}

    sample_matches = matches[:20]
    matched = len(matches) > 0 and mismatches == 0
    return {
        "matched": matched,
        "ts_file": ts_path.name,
        "sample_match_count": len(matches),
        "mismatch_count": mismatches,
        "sample_matches": sample_matches,
        "note": "Correlated by direct file seeking. Checks if IDX byte offset directly points to a TS/TTS sync byte without parsing full H26x streams.",
    }


def discover_files(root: pathlib.Path) -> Dict[str, List[pathlib.Path]]:
    buckets = {"IDX": [], "DIF": [], "NPI": [], "SNF": [], "PIF": [], "STR": []}
    for p in sorted(root.iterdir()):
        if not p.is_file():
            continue
        name = p.name
        if name.endswith("IDX"):
            buckets["IDX"].append(p)
        elif name.endswith("DIF"):
            buckets["DIF"].append(p)
        elif name.endswith("NPI"):
            buckets["NPI"].append(p)
        elif name.endswith("SNF"):
            buckets["SNF"].append(p)
        elif name.endswith("PIF"):
            buckets["PIF"].append(p)
        elif name.endswith("STR"):
            buckets["STR"].append(p)
    return buckets


def infer_segment_order(found: Dict[str, List[pathlib.Path]], pif_entries: List[Dict[str, Any]]) -> List[str]:
    if pif_entries:
        ordered: List[str] = []
        seen = set()
        for seg in pif_entries[0].get("segment_references", []):
            stem = seg.get("stem")
            if stem and stem not in seen:
                ordered.append(stem)
                seen.add(stem)
        if ordered:
            return ordered

    # Fallback: lexicographic order from STR filenames.
    return [p.name[:-3] for p in sorted(found["STR"]) if p.name.endswith("STR")]


def join_decrypted_segments(
    segment_order: List[str],
    decrypted_by_stem: Dict[str, pathlib.Path],
    join_output: pathlib.Path,
) -> Dict[str, Any]:
    if not segment_order:
        return {
            "status": "error",
            "error": "no segment order available",
        }

    missing = [stem for stem in segment_order if stem not in decrypted_by_stem]
    appended_stems = [stem for stem in segment_order if stem in decrypted_by_stem]
    append_paths = [decrypted_by_stem[stem] for stem in appended_stems]
    if not append_paths:
        return {
            "status": "error",
            "error": "no decrypted segments available to join",
            "missing_stems": missing,
        }

    join_output.parent.mkdir(parents=True, exist_ok=True)
    total_bytes = 0
    with join_output.open("wb") as out_f:
        for p in append_paths:
            with p.open("rb") as in_f:
                shutil.copyfileobj(in_f, out_f)
            total_bytes += p.stat().st_size

    return {
        "status": "success" if not missing else "partial",
        "joined_to": str(join_output),
        "segment_count_joined": len(append_paths),
        "segment_stems_joined": appended_stems,
        "missing_stems": missing,
        "output_size_bytes": total_bytes,
    }


def parse_tree(
    root: pathlib.Path,
    fps: Optional[float],
    include_records: bool,
    decrypt_str_dir: Optional[pathlib.Path],
    correlate: bool,
    join: bool,
) -> Dict[str, Any]:
    found = discover_files(root)
    dif_entries = [parse_dif(p) for p in found["DIF"]]
    npi_entries = [parse_npi(p) for p in found["NPI"]]
    snf_entries = [parse_snf(p) for p in found["SNF"]]
    pif_entries = [parse_pif(p) for p in found["PIF"]]
    
    aes_key: Optional[bytes] = None
    key_mode: Optional[str] = None
    if found["STR"] and decrypt_str_dir:
        dvr_key_path = root / "dvr"
        if dvr_key_path.exists():
            try:
                aes_key, key_mode = load_dvr_key(dvr_key_path)
                if key_mode == "fallback_first16":
                    print("warning: using first 16 bytes from 'dvr' as AES key (unrecognized key format).", file=sys.stderr)
                else:
                    print(f"info: loaded dvr key using mode '{key_mode}'.", file=sys.stderr)
            except ValueError as e:
                print(f"warning: {e}", file=sys.stderr)
                aes_key = None
        else:
            print(f"warning: STR decryption requested but key file 'dvr' not found in {root}", file=sys.stderr)

    str_results = []
    decrypted_by_stem: Dict[str, pathlib.Path] = {}
    if aes_key and decrypt_str_dir:
        decrypt_str_dir.mkdir(parents=True, exist_ok=True)
        for str_path in found["STR"]:
            # Keep extension aligned with packet layout for better player compatibility.
            base_name = str_path.name[:-3] if str_path.name.endswith("STR") else str_path.name
            out_ext = ".ts"
            try:
                _, _, layout_hint = detect_ts_layout(str_path)
                if layout_hint == "192-byte TTS":
                    out_ext = ".m2ts"
            except Exception:
                pass
            ts_name = base_name + out_ext
                
            out_path = decrypt_str_dir / ts_name
            print(f"decrypting {str_path.name} -> {out_path}...", file=sys.stderr)
            try:
                decrypt_meta = decrypt_str_file(str_path, aes_key, out_path)
                if str_path.name.endswith("STR"):
                    decrypted_by_stem[str_path.name[:-3]] = out_path
                str_results.append({
                    "file": str_path.name,
                    "decrypted_to": str(out_path),
                    "status": "success",
                    **decrypt_meta,
                })
            except Exception as e:
                print(f"error decrypting {str_path.name}: {e}", file=sys.stderr)
                str_results.append({
                    "file": str_path.name,
                    "status": "error",
                    "error": str(e),
                })

    joined_output: Optional[Dict[str, Any]] = None
    if join:
        if not decrypt_str_dir:
            joined_output = {
                "status": "error",
                "error": "--join requires --decrypt-str",
            }
        elif not aes_key:
            joined_output = {
                "status": "error",
                "error": "--join requires successful STR decryption (provide --decrypt-str and valid dvr key)",
            }
        else:
            segment_order = infer_segment_order(found, pif_entries)
            program_title = pick_program_title(dif_entries)
            if not program_title:
                joined_output = {
                    "status": "error",
                    "error": "--join requires DIF.title to build the output filename",
                }
            else:
                resolved_join_output = resolve_join_output_path(
                    decrypt_str_dir,
                    program_title,
                    segment_order,
                    decrypted_by_stem,
                )
                joined_output = join_decrypted_segments(segment_order, decrypted_by_stem, resolved_join_output)

    result: Dict[str, Any] = {
        "root": str(root),
        "files_found": {k: [p.name for p in v] for k, v in found.items()},
        "format_notes": {
            "idx_record_layout": "8 x uint32 little-endian, 32 bytes per record",
            "idx_kind_map": {"3": "I-frame", "4": "P-frame", "8": "B-frame", "64": "checkpoint / coarse seek record"},
            "idx_offset_units": "bytes within the segment payload; 192-byte aligned in supplied samples",
        },
        "dif": dif_entries,
        "npi": npi_entries,
        "snf": snf_entries,
        "pif": pif_entries,
        "str_decryption": str_results,
        "joined_output": joined_output,
        "idx": [],
    }

    total_frames = 0
    total_checkpoints = 0
    total_estimated_seconds = 0.0
    any_duration = False

    for idx_path in found["IDX"]:
        summary, records = summarize_idx(idx_path, fps)
        total_frames += summary.frame_count
        total_checkpoints += summary.checkpoint_count
        if summary.duration_estimate_seconds is not None:
            total_estimated_seconds += summary.duration_estimate_seconds
            any_duration = True

        entry: Dict[str, Any] = {
            "summary": asdict(summary),
        }
        if include_records:
            entry["records"] = [r.to_dict() for r in records]
        
        if correlate and decrypt_str_dir is not None:
            idx_base = re.sub(r"IDX$", "", idx_path.name)
            candidates = [
                decrypt_str_dir / f"{idx_base}.ts",
                decrypt_str_dir / f"{idx_base}.m2ts",
            ]
            ts_path = next((p for p in candidates if p.exists()), None)
            if ts_path is not None:
                entry["ts_correlation"] = correlate_idx_to_ts(records, ts_path)
                
        result["idx"].append(entry)

    result["global_summary"] = {
        "idx_file_count": len(found["IDX"]),
        "total_frames": total_frames,
        "total_checkpoints": total_checkpoints,
        "estimated_duration_seconds": round(total_estimated_seconds, 3) if any_duration else None,
        "estimated_duration_hms": hms_from_seconds(total_estimated_seconds) if any_duration else None,
        "fps_used_for_duration_estimate": fps,
    }
    return result


def main(argv: Optional[List[str]] = None) -> int:
    ap = argparse.ArgumentParser(description="Parse LG TV metadata/index sidecar files and optionally decrypt STR files.")
    ap.add_argument("root", help="Directory containing LG TV sidecar files")
    ap.add_argument("--fps", type=float, default=25.0, help="Frame rate for IDX duration estimates (default: 25.0)")
    ap.add_argument("--no-duration", action="store_true", help="Disable duration estimates from frame counts")
    ap.add_argument("--include-records", action="store_true", help="Include every IDX record in JSON output")
    ap.add_argument("--pretty", action="store_true", help="Pretty-print JSON")
    ap.add_argument("--report-file", dest="report_file", help="Write JSON report to this path instead of stdout")
    ap.add_argument("--decrypt-str", dest="decrypt_str_dir", help="Directory where decrypted STR files (.ts/.m2ts) will be written")
    ap.add_argument("--join", action="store_true", help="Join decrypted STR segments into one file in --decrypt-str, named from sanitized DIF.title")
    ap.add_argument("--correlate", action="store_true", help="Correlate IDX frames with decrypted STR frames (requires --decrypt-str)")
    args = ap.parse_args(argv)

    root = pathlib.Path(args.root)
    if not root.exists() or not root.is_dir():
        print(f"error: {root} is not a directory", file=sys.stderr)
        return 2

    fps = None if args.no_duration else args.fps
    decrypt_str_dir = pathlib.Path(args.decrypt_str_dir) if args.decrypt_str_dir else None

    result = parse_tree(
        root=root,
        fps=fps,
        include_records=args.include_records,
        decrypt_str_dir=decrypt_str_dir,
        correlate=args.correlate,
        join=args.join,
    )

    text = json.dumps(result, indent=2 if args.pretty else None, ensure_ascii=False)
    if args.report_file:
        pathlib.Path(args.report_file).write_text(text, encoding="utf-8")
    else:
        print(text)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
