#!/usr/bin/env python3
"""Standalone PGR 240 FPS Lua hook patcher.

Usage:
  python3 apply_pgr_240fps.py --game-dir "/path/to/Punishing Gray Raven" --apply
  python3 apply_pgr_240fps.py --game-dir "/path/to/Punishing Gray Raven" --status
  python3 apply_pgr_240fps.py --game-dir "/path/to/Punishing Gray Raven" --disable

This patches only assets/temp/lua/matrix.ab::XUiMain.lua by adding/removing the
PgrNativeFpsTimer Application.targetFrameRate hook. It makes a backup before
writing and refuses to edit while PGR.exe is running unless --force is supplied.
"""

from __future__ import annotations

import argparse
import ctypes
import ctypes.util
import datetime as dt
import hashlib
import re
import shutil
import struct
import subprocess
from pathlib import Path


MATRIX_SCOPE = "matrix"
MATRIX_LUA_ASSET = "assets/temp/lua/matrix.ab"
SERIALIZED_NAME = "XUiMain.lua"
PATCH_MARKER = "PgrNativeFpsTimer"
PATCH_LINE_TEMPLATE = (
    "    if not XUiMain.PgrNativeFpsTimer then local f=function() "
    "CS.UnityEngine.Application.targetFrameRate={fps} end f() "
    "XUiMain.PgrNativeFpsTimer=XScheduleManager.ScheduleForever(f,2000) end"
)
DEFAULT_GAME_DIR = Path("/Volumes/Lucia/Steam Games/SteamLibrary/steamapps/common/Punishing Gray Raven")

DECRYPT_KEY_EVEN_SOURCE = "fl[MQKL][s_P_Y[L"
DECRYPT_KEY_ODD_SOURCE = "lFg]fZNn\ryGU_\x0cv\x08"
NATIVE_ASSET_BUNDLE_DECRYPT_KEY = b"XxecodrPeGaka2e6"
UNITYFS_COMPRESSION = {0: "none", 1: "lzma", 2: "lz4", 3: "lz4hc"}


def sha1(data: bytes) -> str:
    return hashlib.sha1(data).hexdigest()


def align4(value: int) -> int:
    return (value + 3) & ~3


def align16(value: int) -> int:
    return (value + 15) & ~15


def read_cstring(data: bytes, offset: int) -> tuple[str, int]:
    end = data.find(b"\0", offset)
    if end == -1:
        raise ValueError("unterminated string")
    return data[offset:end].decode("utf-8", errors="replace"), end + 1


def unityfs_header_fields_offset(data: bytes) -> int:
    offset = data.find(b"\0") + 1
    offset += 4
    offset = data.find(b"\0", offset) + 1
    offset = data.find(b"\0", offset) + 1
    if offset <= 0 or offset + 20 > len(data):
        raise ValueError("UnityFS header size fields not found")
    return offset


def parse_unityfs_header(data: bytes) -> dict[str, object] | None:
    signature, offset = read_cstring(data, 0)
    if signature != "UnityFS":
        return None
    version = struct.unpack_from(">I", data, offset)[0]
    offset += 4
    unity_version, offset = read_cstring(data, offset)
    generator_version, offset = read_cstring(data, offset)
    if len(data) < offset + 20:
        raise ValueError("truncated UnityFS size fields")
    file_size, compressed_info_size, uncompressed_info_size, flags = struct.unpack_from(">QIII", data, offset)
    compression = flags & 0x3F
    return {
        "signature": signature,
        "version": version,
        "unity_version": unity_version,
        "generator_version": generator_version,
        "file_size": file_size,
        "compressed_info_size": compressed_info_size,
        "uncompressed_info_size": uncompressed_info_size,
        "flags": flags,
        "compression": UNITYFS_COMPRESSION.get(compression, f"unknown-{compression}"),
        "directory_info_at_end": bool(flags & 0x80),
        "header_size": offset + 20,
    }


def lz4_decompress_block(data: bytes, expected_size: int) -> bytes:
    out = bytearray()
    index = 0
    while index < len(data):
        token = data[index]
        index += 1
        literal_len = token >> 4
        if literal_len == 15:
            while True:
                value = data[index]
                index += 1
                literal_len += value
                if value != 255:
                    break
        out.extend(data[index : index + literal_len])
        index += literal_len
        if index >= len(data):
            break
        offset = data[index] | (data[index + 1] << 8)
        index += 2
        if offset == 0 or offset > len(out):
            raise ValueError("invalid lz4 match offset")
        match_len = token & 0x0F
        if match_len == 15:
            while True:
                value = data[index]
                index += 1
                match_len += value
                if value != 255:
                    break
        match_len += 4
        for _ in range(match_len):
            out.append(out[-offset])
    if len(out) != expected_size:
        raise ValueError(f"lz4 size mismatch: got {len(out)}, expected {expected_size}")
    return bytes(out)


def lz4_hc_compress(data: bytes, level: int = 12) -> bytes:
    library_path = ctypes.util.find_library("lz4")
    if not library_path:
        raise RuntimeError("liblz4 not found; install lz4 or expose liblz4 before patching")
    library = ctypes.CDLL(library_path)
    library.LZ4_compressBound.argtypes = [ctypes.c_int]
    library.LZ4_compressBound.restype = ctypes.c_int
    library.LZ4_compress_HC.argtypes = [ctypes.c_char_p, ctypes.c_char_p, ctypes.c_int, ctypes.c_int, ctypes.c_int]
    library.LZ4_compress_HC.restype = ctypes.c_int
    output = ctypes.create_string_buffer(library.LZ4_compressBound(len(data)))
    size = library.LZ4_compress_HC(data, output, len(data), len(output), level)
    if size <= 0:
        raise RuntimeError("LZ4_compress_HC failed")
    return output.raw[:size]


def decompress_unityfs_directory(compressed: bytes, compression: int, uncompressed_size: int) -> bytes:
    if compression == 0:
        if len(compressed) != uncompressed_size:
            raise ValueError("uncompressed size mismatch")
        return compressed
    if compression in {2, 3}:
        return lz4_decompress_block(compressed, uncompressed_size)
    raise ValueError(f"unsupported UnityFS compression: {compression}")


def parse_unityfs_directory_bytes(directory: bytes) -> dict[str, object]:
    offset = 16
    block_count = struct.unpack_from(">I", directory, offset)[0]
    offset += 4
    blocks = []
    for _ in range(block_count):
        uncompressed, compressed_size, block_flags = struct.unpack_from(">IIH", directory, offset)
        offset += 10
        blocks.append({"uncompressed": uncompressed, "compressed": compressed_size, "flags": block_flags})
    node_count = struct.unpack_from(">I", directory, offset)[0]
    offset += 4
    nodes = []
    for _ in range(node_count):
        node_offset, node_size, node_flags = struct.unpack_from(">QQI", directory, offset)
        offset += 20
        path, offset = read_cstring(directory, offset)
        nodes.append({"offset": node_offset, "size": node_size, "flags": node_flags, "path": path})
    return {"blocks": blocks, "nodes": nodes, "directory_size": len(directory)}


def protected_directory_preview(data: bytes, header: dict[str, object]) -> dict[str, object]:
    compressed_size = int(header["compressed_info_size"])
    if bool(header["directory_info_at_end"]):
        start = int(header["file_size"]) - compressed_size
    else:
        start = int(header["header_size"])
        if int(header["flags"]) & 0x400:
            start = align16(start)
    return {"offset": start, "size": compressed_size}


def parse_protected_metadata_payload(payload: bytes) -> dict[str, object] | None:
    if len(payload) < 4:
        return None
    offset = 4
    blobs = []
    for _ in range(2):
        end = payload.find(b"\0", offset)
        if end == -1:
            return None
        blobs.append(payload[offset:end])
        offset = end + 1
    return {"extra_u32": int.from_bytes(payload[:4], "big"), "blobs": blobs, "block_info_offset": offset}


def decrypt_protected_blob(blob: bytes, key: bytes = NATIVE_ASSET_BUNDLE_DECRYPT_KEY) -> bytes | None:
    if len(blob) != 32 or len(key) != 16:
        return None
    try:
        result = subprocess.run(
            ["openssl", "enc", "-aes-128-ctr", "-K", key.hex(), "-iv", blob[16:].hex(), "-nopad", "-nosalt"],
            input=blob[:16],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            check=True,
        )
    except (FileNotFoundError, subprocess.CalledProcessError):
        return None
    return result.stdout


def protected_seed_from_metadata(metadata: dict[str, object]) -> bytes | None:
    blobs = metadata.get("blobs")
    if not isinstance(blobs, list) or not blobs or not isinstance(blobs[0], bytes):
        return None
    return decrypt_protected_blob(blobs[0])


def protected_context_from_seed(seed: bytes) -> list[int] | None:
    if len(seed) != 16:
        return None
    context = [0] * 32
    for index in range(16):
        byte = seed[index // 2]
        nibble = byte >> 4 if index % 2 == 0 else byte & 0x0F
        context[nibble] = index
    assignments = [
        (0x10, seed[8] >> 4), (0x14, seed[8] & 0x0F), (0x18, seed[9] >> 4), (0x1C, seed[9] & 0x0F),
        (0x11, seed[10] >> 4), (0x15, seed[10] & 0x0F), (0x19, seed[11] >> 4), (0x1D, seed[11] & 0x0F),
        (0x12, seed[12] >> 4), (0x16, seed[12] & 0x0F), (0x1A, seed[13] >> 4), (0x1E, seed[13] & 0x0F),
        (0x13, seed[14] >> 4), (0x17, seed[14] & 0x0F), (0x1B, seed[15] >> 4), (0x1F, seed[15] & 0x0F),
    ]
    for offset, value in assignments:
        context[offset] = value
    return context


def protected_shift(context: list[int], counter: int) -> int:
    return (context[0x1C + ((counter >> 6) & 3)] + context[0x18 + ((counter >> 4) & 3)] + context[0x14 + ((counter >> 2) & 3)] + context[0x10 + (counter & 3)]) & 0xFF


def protected_decode_byte(value: int, context: list[int], counter: int) -> int:
    shift = protected_shift(context, counter)
    return (((context[value >> 4] - shift) & 0x0F) << 4) | ((context[value & 0x0F] - shift) & 0x0F)


def protected_encode_byte(value: int, context: list[int], counter: int) -> int:
    shift = protected_shift(context, counter)
    high = value >> 4
    low = value & 0x0F
    encoded_high = next(index for index in range(16) if ((context[index] - shift) & 0x0F) == high)
    encoded_low = next(index for index in range(16) if ((context[index] - shift) & 0x0F) == low)
    return (encoded_high << 4) | encoded_low


def transform_protected_lz4_controls(data: bytes, context: list[int], counter: int, encode: bool = False) -> bytes:
    result = bytearray(data)
    offset = 0
    sequence_counter = counter
    while offset < len(result):
        sequence_start = offset
        token = protected_decode_byte(result[offset], context, sequence_counter) if not encode else result[offset]
        if encode:
            result[offset] = protected_encode_byte(token, context, sequence_counter)
        else:
            result[offset] = token
        offset += 1
        sequence_counter += 1
        control_counter = sequence_counter
        literal_len = token >> 4
        if literal_len == 15:
            while offset < len(result):
                value = protected_decode_byte(result[offset], context, control_counter) if not encode else result[offset]
                if encode:
                    result[offset] = protected_encode_byte(value, context, control_counter)
                else:
                    result[offset] = value
                offset += 1
                control_counter += 1
                literal_len += value
                if value != 255:
                    break
        offset += literal_len
        if offset - sequence_start >= len(result) or offset + 1 >= len(result):
            break
        for _ in range(2):
            value = result[offset]
            result[offset] = protected_encode_byte(value, context, control_counter) if encode else protected_decode_byte(value, context, control_counter)
            offset += 1
            control_counter += 1
        if token & 0x0F == 15:
            while offset < len(result):
                value = protected_decode_byte(result[offset], context, control_counter) if not encode else result[offset]
                if encode:
                    result[offset] = protected_encode_byte(value, context, control_counter)
                else:
                    result[offset] = value
                offset += 1
                control_counter += 1
                if value != 255:
                    break
    return bytes(result)


def parse_unityfs_directory(data: bytes, header: dict[str, object]) -> dict[str, object]:
    compressed_size = int(header["compressed_info_size"])
    uncompressed_size = int(header["uncompressed_info_size"])
    flags = int(header["flags"])
    compression = flags & 0x3F
    if flags & 0x1000:
        protected = protected_directory_preview(data, header)
        protected_start = int(protected["offset"])
        metadata = parse_protected_metadata_payload(data[protected_start:])
        if metadata:
            base = protected_start + int(metadata["block_info_offset"])
            for skip in range(16):
                start = base + skip
                end = start + compressed_size
                if end > len(data):
                    continue
                try:
                    directory = decompress_unityfs_directory(data[start:end], compression, uncompressed_size)
                    parsed = parse_unityfs_directory_bytes(directory)
                except ValueError:
                    continue
                parsed["directory_info_offset"] = start
                return parsed
        raise ValueError("unable to locate protected UnityFS directory info")
    start = int(header["file_size"]) - compressed_size if bool(header["directory_info_at_end"]) else int(header["header_size"])
    if not bool(header["directory_info_at_end"]) and flags & 0x400:
        start = align16(start)
    directory = decompress_unityfs_directory(data[start : start + compressed_size], compression, uncompressed_size)
    parsed = parse_unityfs_directory_bytes(directory)
    parsed["directory_info_offset"] = start
    return parsed


def decompress_bundle_data_blocks(data: bytes, header: dict[str, object], directory: dict[str, object], seed: bytes | None) -> bytes:
    blocks = directory["blocks"]
    assert isinstance(blocks, list)
    start = align16(int(directory["directory_info_offset"]) + int(header["compressed_info_size"]))
    context = protected_context_from_seed(seed) if seed else None
    output = bytearray()
    for index, block in enumerate(blocks):
        compressed_size = int(block["compressed"])
        uncompressed_size = int(block["uncompressed"])
        compression = int(block["flags"]) & 0x3F
        compressed = data[start : start + compressed_size]
        if context and compression in {2, 3}:
            compressed = transform_protected_lz4_controls(compressed, context, index, encode=False)
        output.extend(decompress_unityfs_directory(compressed, compression, uncompressed_size))
        start += compressed_size
    return bytes(output)


def decode_bundle_payload(data: bytes) -> tuple[dict[str, object], dict[str, object], bytes]:
    header = parse_unityfs_header(data)
    if not header:
        raise ValueError("not a UnityFS bundle")
    directory = parse_unityfs_directory(data, header)
    seed = None
    if int(header["flags"]) & 0x1000:
        protected = protected_directory_preview(data, header)
        metadata = parse_protected_metadata_payload(data[int(protected["offset"]):])
        if metadata:
            seed = protected_seed_from_metadata(metadata)
    return header, directory, decompress_bundle_data_blocks(data, header, directory, seed)


def msgpack_parse(data: bytes, offset: int = 0):
    marker = data[offset]
    offset += 1
    if marker <= 0x7F:
        return marker, offset
    if marker >= 0xE0:
        return marker - 256, offset
    if 0x80 <= marker <= 0x8F:
        values = {}
        for _ in range(marker & 0x0F):
            key, offset = msgpack_parse(data, offset)
            value, offset = msgpack_parse(data, offset)
            values[key] = value
        return values, offset
    if 0x90 <= marker <= 0x9F:
        values = []
        for _ in range(marker & 0x0F):
            value, offset = msgpack_parse(data, offset)
            values.append(value)
        return values, offset
    if 0xA0 <= marker <= 0xBF:
        size = marker & 0x1F
        return data[offset : offset + size].decode("utf-8", errors="replace"), offset + size
    if marker == 0xC0:
        return None, offset
    if marker == 0xC2:
        return False, offset
    if marker == 0xC3:
        return True, offset
    if marker == 0xCC:
        return data[offset], offset + 1
    if marker == 0xCD:
        return int.from_bytes(data[offset : offset + 2], "big"), offset + 2
    if marker == 0xCE:
        return int.from_bytes(data[offset : offset + 4], "big"), offset + 4
    if marker == 0xCF:
        return int.from_bytes(data[offset : offset + 8], "big"), offset + 8
    if marker == 0xD0:
        return int.from_bytes(data[offset : offset + 1], "big", signed=True), offset + 1
    if marker == 0xD1:
        return int.from_bytes(data[offset : offset + 2], "big", signed=True), offset + 2
    if marker == 0xD2:
        return int.from_bytes(data[offset : offset + 4], "big", signed=True), offset + 4
    if marker == 0xD3:
        return int.from_bytes(data[offset : offset + 8], "big", signed=True), offset + 8
    if marker == 0xD9:
        size = data[offset]
        offset += 1
        return data[offset : offset + size].decode("utf-8", errors="replace"), offset + size
    if marker == 0xDA:
        size = int.from_bytes(data[offset : offset + 2], "big")
        offset += 2
        return data[offset : offset + size].decode("utf-8", errors="replace"), offset + size
    if marker == 0xDC:
        count = int.from_bytes(data[offset : offset + 2], "big")
        offset += 2
        values = []
        for _ in range(count):
            value, offset = msgpack_parse(data, offset)
            values.append(value)
        return values, offset
    if marker == 0xDE:
        count = int.from_bytes(data[offset : offset + 2], "big")
        offset += 2
        values = {}
        for _ in range(count):
            key, offset = msgpack_parse(data, offset)
            value, offset = msgpack_parse(data, offset)
            values[key] = value
        return values, offset
    raise ValueError(f"unsupported msgpack marker 0x{marker:02x} at 0x{offset - 1:x}")


def decode_matrix_index_file(path: Path) -> dict[str, list[object]]:
    _header, _directory, payload = decode_bundle_payload(path.read_bytes())
    for offset, marker in enumerate(payload):
        if marker != 0x93:
            continue
        try:
            value, _end = msgpack_parse(payload, offset)
        except Exception:
            continue
        if isinstance(value, list) and len(value) == 3 and isinstance(value[0], dict):
            table = value[0]
            if all(isinstance(k, str) and isinstance(v, list) and len(v) == 3 for k, v in list(table.items())[:50]):
                return table
    raise ValueError(f"matrix index MessagePack table not found: {path}")


def find_embedded_text_asset(payload: bytes, serialized_name: str) -> dict[str, object] | None:
    name_bytes = serialized_name.encode("utf-8")
    start = 0
    while True:
        name_offset = payload.find(name_bytes, start)
        if name_offset == -1:
            return None
        length_offset = name_offset - 4
        if length_offset >= 0 and struct.unpack_from("<I", payload, length_offset)[0] == len(name_bytes):
            content_size_offset = align4(name_offset + len(name_bytes))
            content_size = struct.unpack_from("<I", payload, content_size_offset)[0]
            content_offset = content_size_offset + 4
            if 0 <= content_size <= len(payload) - content_offset:
                return {"name_offset": name_offset, "content_offset": content_offset, "content_size": content_size, "content": payload[content_offset : content_offset + content_size]}
        start = name_offset + 1


def resolve_matrix_bundle(game_dir: Path, logical_asset: str) -> tuple[str, list[object], Path] | None:
    for scope in ("document", "resource"):
        index_path = game_dir / "PGR_Data" / "StreamingAssets" / scope / MATRIX_SCOPE / "index"
        if not index_path.exists():
            continue
        table = decode_matrix_index_file(index_path)
        entry = table.get(logical_asset)
        if not entry:
            continue
        bundle_path = game_dir / "PGR_Data" / "StreamingAssets" / scope / MATRIX_SCOPE / str(entry[0])
        if bundle_path.exists():
            return scope, entry, bundle_path
    return None


def same_size_lua_patch(original: bytes, text: str) -> bytes:
    old_size = len(original)
    patched = text
    comment_pattern = re.compile(r"^[ \t]*--.*(?:\r?\n)", re.M)
    while len(patched.encode("utf-8")) > old_size:
        match = comment_pattern.search(patched)
        if not match:
            break
        patched = patched[: match.start()] + patched[match.end() :]
    patched_bytes = patched.encode("utf-8")
    if len(patched_bytes) > old_size:
        raise ValueError(f"patched Lua is {len(patched_bytes) - old_size} byte(s) too large after comment trimming")
    if len(patched_bytes) < old_size:
        marker = "function XUiMain:OnStart()"
        if marker not in patched:
            raise ValueError("XUiMain:OnStart marker missing for size padding")
        patched = patched.replace(marker, (" " * (old_size - len(patched_bytes))) + marker, 1)
        patched_bytes = patched.encode("utf-8")
    if len(patched_bytes) != old_size:
        raise ValueError("patched Lua byte length mismatch")
    return patched_bytes


def fps_lua_patch_text(text: str, fps: int) -> tuple[str, bool]:
    line = PATCH_LINE_TEMPLATE.format(fps=fps)
    if PATCH_MARKER in text:
        patched = re.sub(r"targetFrameRate\s*=\s*-?\d+", f"targetFrameRate={fps}", text)
        return patched, patched != text
    newline = "\r\n" if "\r\n" in text else "\n"
    anchor = "    CS.XInputManager.SetCurInputMap(CS.XInputMapId.System)"
    if anchor not in text:
        raise ValueError("XUiMain:OnStart input-map anchor not found")
    return text.replace(anchor, anchor + newline + line, 1), True


def fps_lua_disable_text(text: str) -> tuple[str, bool]:
    lines = text.splitlines(keepends=True)
    filtered = [line for line in lines if PATCH_MARKER not in line]
    return "".join(filtered), len(filtered) != len(lines)


def rewrite_protected_text_asset(path: Path, serialized_name: str, new_content: bytes) -> tuple[bytes, list[int]]:
    data = path.read_bytes()
    header = parse_unityfs_header(data)
    if not header:
        raise ValueError("not a UnityFS bundle")
    directory = parse_unityfs_directory(data, header)
    protected = protected_directory_preview(data, header)
    metadata = parse_protected_metadata_payload(data[int(protected["offset"]):])
    if not metadata:
        raise ValueError("protected UnityFS metadata not found")
    seed = protected_seed_from_metadata(metadata)
    context = protected_context_from_seed(seed) if seed else None
    if not context:
        raise ValueError("protected UnityFS context not available")
    _header, _directory, payload = decode_bundle_payload(data)
    embedded = find_embedded_text_asset(payload, serialized_name)
    if not embedded:
        raise ValueError(f"embedded TextAsset not found: {serialized_name}")
    old_content = embedded["content"]
    assert isinstance(old_content, bytes)
    if len(new_content) != len(old_content):
        raise ValueError("replacement TextAsset content must preserve byte length")
    payload_bytes = bytearray(payload)
    content_offset = int(embedded["content_offset"])
    payload_bytes[content_offset : content_offset + len(old_content)] = new_content

    blocks = directory["blocks"]
    assert isinstance(blocks, list)
    block_size = 0x20000
    changed_blocks: list[tuple[int, bytes]] = []
    for index, block in enumerate(blocks):
        uncompressed_size = int(block["uncompressed"])
        start = index * block_size
        old_block = payload[start : start + uncompressed_size]
        new_block = bytes(payload_bytes[start : start + uncompressed_size])
        if old_block != new_block:
            changed_blocks.append((index, new_block))
    if not changed_blocks:
        return data, []

    directory_offset = int(directory["directory_info_offset"])
    old_info_size = int(header["compressed_info_size"])
    data_start = align16(directory_offset + old_info_size)
    old_compressed_blocks = []
    cursor = data_start
    for block in blocks:
        compressed_size = int(block["compressed"])
        old_compressed_blocks.append(data[cursor : cursor + compressed_size])
        cursor += compressed_size
    if data[cursor:]:
        raise ValueError(f"unexpected UnityFS trailing bytes: {len(data[cursor:])}")

    new_compressed_blocks = list(old_compressed_blocks)
    new_compressed_sizes = [int(block["compressed"]) for block in blocks]
    for index, block_data in changed_blocks:
        compressed = lz4_hc_compress(block_data)
        protected_compressed = transform_protected_lz4_controls(compressed, context, index, encode=True)
        decoded = transform_protected_lz4_controls(protected_compressed, context, index, encode=False)
        roundtrip = decompress_unityfs_directory(decoded, int(blocks[index]["flags"]) & 0x3F, int(blocks[index]["uncompressed"]))
        if roundtrip != block_data:
            raise ValueError(f"protected LZ4 block {index} roundtrip failed")
        new_compressed_blocks[index] = protected_compressed
        new_compressed_sizes[index] = len(protected_compressed)

    directory_plain = bytearray(decompress_unityfs_directory(data[directory_offset : directory_offset + old_info_size], int(header["flags"]) & 0x3F, int(header["uncompressed_info_size"])))
    for index, compressed_size in enumerate(new_compressed_sizes):
        struct.pack_into(">I", directory_plain, 20 + index * 10 + 4, compressed_size)
    new_directory_compressed = lz4_hc_compress(bytes(directory_plain))
    new_info_size = len(new_directory_compressed)
    new_data_start = align16(directory_offset + new_info_size)
    output = bytearray(data[:directory_offset])
    output += new_directory_compressed
    output += b"\0" * (new_data_start - len(output))
    for block in new_compressed_blocks:
        output += block
    struct.pack_into(">QIII", output, unityfs_header_fields_offset(output), len(output), new_info_size, int(header["uncompressed_info_size"]), int(header["flags"]))
    _verified_header, _verified_directory, verified_payload = decode_bundle_payload(bytes(output))
    verified = find_embedded_text_asset(verified_payload, serialized_name)
    if not verified or verified["content"] != new_content:
        raise ValueError("bundle rewrite verification failed")
    return bytes(output), [index for index, _block in changed_blocks]


def pgr_running() -> bool:
    try:
        result = subprocess.run(["ps", "-axo", "comm,args"], stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True, check=True)
    except Exception:
        return False
    return "PGR.exe" in result.stdout


def inspect_fps(game_dir: Path) -> tuple[bool, list[int], tuple[str, list[object], Path], bytes]:
    active = resolve_matrix_bundle(game_dir, MATRIX_LUA_ASSET)
    if not active:
        raise ValueError(f"active matrix bundle not found for {MATRIX_LUA_ASSET}")
    _scope, _entry, bundle_path = active
    _header, _directory, payload = decode_bundle_payload(bundle_path.read_bytes())
    embedded = find_embedded_text_asset(payload, SERIALIZED_NAME)
    if not embedded:
        raise ValueError(f"{SERIALIZED_NAME} not found in {bundle_path}")
    content = embedded["content"]
    assert isinstance(content, bytes)
    text = content.decode("utf-8", errors="replace")
    targets = sorted(set(int(value) for value in re.findall(r"targetFrameRate\s*=\s*(-?\d+)", text)))
    return PATCH_MARKER in text, targets, active, content


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--game-dir", type=Path, default=DEFAULT_GAME_DIR, help="PGR install directory")
    parser.add_argument("--fps", type=int, default=240, help="target FPS to apply")
    parser.add_argument("--status", action="store_true", help="show current hook status")
    parser.add_argument("--apply", action="store_true", help="apply/update the FPS hook")
    parser.add_argument("--disable", action="store_true", help="remove the FPS hook")
    parser.add_argument("--force", action="store_true", help="allow editing while PGR.exe appears to be running")
    parser.add_argument("--backup-dir", type=Path, default=Path("pgr_240fps_backups"), help="backup directory")
    args = parser.parse_args()

    game_dir = args.game_dir.expanduser().resolve()
    if not (game_dir / "PGR.exe").exists():
        raise SystemExit(f"PGR.exe not found under --game-dir: {game_dir}")
    if args.apply and args.disable:
        raise SystemExit("choose only one of --apply or --disable")

    patched, targets, active, content = inspect_fps(game_dir)
    scope, entry, bundle_path = active
    print(f"bundle\t{scope}\t{entry[0]}\tsha1 {sha1(bundle_path.read_bytes())}\t{bundle_path}")
    print(f"fps-state\t{'patched' if patched else 'stock'}\ttargets {','.join(str(v) for v in targets) if targets else '<none>'}")
    if args.status or (not args.apply and not args.disable):
        return 0 if patched else 1

    if scope != "document":
        raise SystemExit(f"refusing to patch packaged {scope} bundle; expected a document override")
    if pgr_running() and not args.force:
        raise SystemExit("PGR.exe appears to be running; close it first or pass --force")

    text = content.decode("utf-8")
    patched_text, changed = fps_lua_disable_text(text) if args.disable else fps_lua_patch_text(text, args.fps)
    if not changed:
        print("no-op\talready in requested state")
        return 0
    patched_content = same_size_lua_patch(content, patched_text)
    new_data, changed_blocks = rewrite_protected_text_asset(bundle_path, SERIALIZED_NAME, patched_content)

    stamp = dt.datetime.now().strftime("%Y%m%d-%H%M%S")
    backup_root = args.backup_dir.expanduser().resolve()
    backup_root.mkdir(parents=True, exist_ok=True)
    backup = backup_root / f"{bundle_path.name}.{stamp}.bak"
    shutil.copy2(bundle_path, backup)
    bundle_path.write_bytes(new_data)
    print(f"backup\t{backup}")
    print(f"patch\t{'disable' if args.disable else 'apply'}\tchanged_blocks {','.join(str(i) for i in changed_blocks)}\tnew_sha1 {sha1(new_data)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
