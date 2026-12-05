#!/usr/bin/env python3
"""Standalone intended solver for Lousy Player.

This emulates the bytecode interpreter recovered from player.exe. It deliberately
parses RIFF chunks instead of assuming a fixed 44-byte WAV header.
"""
from __future__ import annotations

import argparse
import struct
from pathlib import Path


def read_pcm16_mono_wav(path: Path) -> list[int]:
    """Return signed 16-bit samples from a PCM, mono WAV file."""
    blob = path.read_bytes()
    if len(blob) < 12 or blob[:4] != b"RIFF" or blob[8:12] != b"WAVE":
        raise ValueError("not a RIFF/WAVE file")

    cursor = 12
    fmt = data = None
    while cursor + 8 <= len(blob):
        chunk_id = blob[cursor : cursor + 4]
        chunk_size = struct.unpack_from("<I", blob, cursor + 4)[0]
        start = cursor + 8
        end = start + chunk_size
        if end > len(blob):
            raise ValueError(f"truncated {chunk_id!r} chunk")
        if chunk_id == b"fmt ":
            fmt = blob[start:end]
        elif chunk_id == b"data":
            data = blob[start:end]
        cursor = end + (chunk_size & 1)  # RIFF chunks use even-byte padding.

    if fmt is None or data is None or len(fmt) < 16:
        raise ValueError("WAV is missing fmt or data chunk")
    audio_format, channels, _rate, _byte_rate, block_align, bits = struct.unpack_from("<HHIIHH", fmt)
    if (audio_format, channels, block_align, bits) != (1, 1, 2, 16):
        raise ValueError("expected 16-bit mono PCM WAV")
    if len(data) % 2:
        raise ValueError("PCM data has an odd byte length")
    return list(struct.unpack("<" + "h" * (len(data) // 2), data))


def emulate(samples: list[int], trace: bool = False) -> bytes:
    """Execute the VM instruction words used by player.exe."""
    a = b = index = 0
    reached_zero = False
    output = bytearray()
    ip = 0

    # These are the raw high-byte dispatch values found in player.exe's handler table.
    names = {
        0x73: "LOAD_A", 0x72: "LOAD_B", 0x71: "LOAD_I", 0x13: "LOAD_MEM",
        0x43: "XOR_A", 0x52: "ADD_I", 0x33: "OUTPUT", 0x22: "INC_I",
        0x21: "DEC_B", 0x03: "JNZ", 0x9C: "HALT",
    }

    while True:
        if not 0 <= ip < len(samples):
            raise ValueError(f"instruction pointer escaped WAV data: {ip}")
        word = samples[ip] & 0xFFFF
        current_ip = ip
        ip += 1
        opcode, operand = word >> 8, word & 0xFF
        if trace and opcode:
            print(f"ip={current_ip:03d} word={word:04x} {names.get(opcode, 'UNKNOWN')} {operand:02x}")

        if opcode == 0x00:
            continue  # The WAV begins with silent zero samples.
        if opcode == 0x73:
            a = operand
        elif opcode == 0x72:
            b = operand
        elif opcode == 0x71:
            index = operand
        elif opcode == 0x13:
            if not 0 <= index < len(samples):
                raise ValueError(f"memory index out of range: {index}")
            a = samples[index] & 0xFF
        elif opcode == 0x43:
            a ^= operand
        elif opcode == 0x52:
            a = (a + index) & 0xFF
        elif opcode == 0x33:
            output.append(a)
        elif opcode == 0x22:
            index = (index + 1) & 0xFF
        elif opcode == 0x21:
            b = (b - 1) & 0xFF
            reached_zero = b == 0
        elif opcode == 0x03:
            if not reached_zero:
                ip += operand - 0x100 if operand >= 0x80 else operand
        elif opcode == 0x9C:
            return bytes(output)
        else:
            raise ValueError(f"unknown opcode {opcode:02x} at sample {current_ip}")


def main() -> None:
    parser = argparse.ArgumentParser(description="Solve the Lousy Player VM challenge.")
    parser.add_argument("wav", nargs="?", default="../dist/symphony.wav", type=Path)
    parser.add_argument("--trace", action="store_true", help="print every non-zero VM instruction")
    args = parser.parse_args()
    plaintext = emulate(read_pcm16_mono_wav(args.wav), args.trace)
    print(plaintext.decode("ascii"))


if __name__ == "__main__":
    main()
