# Lousy Player

| | |
|---|---|
| **Category** | Reverse Engineering |
| **Difficulty** | Medium |
| **Author** | Doubleraptor |
| **Phase** | Wave 1 |

**Challenge Description:**

> My player had one job. It was supposed to grant me peace by playing wonderful music and now it does anything but that. If it was alive, I bet it'd be XORry... Anyway, I need you to play the audio to put my mind at ease. You'll get a flag in return. P.S. Don't be like the previous player.

---

## Overview

The supplied `player.exe` is not a conventional media player. It opens `symphony.wav`, interprets each 16-bit PCM sample as a virtual-machine (VM) instruction, decodes bytes into an internal output buffer, and only reports whether the result has the expected checksum. It intentionally never prints the decoded buffer.

The solve is therefore:

```text
Reverse player.exe → recover the VM instruction set → emulate the WAV program → print the flag.
```


## 1. Run the program

Keep `player.exe` and `symphony.wav` in the same directory. On Windows, run:

```powershell
.\player.exe
```

It prints:

```text
LOUSY PLAYER / diagnostic mode
Track decoded. Audio output sink is offline.
```

This proves the file is accepted and decoded, while also revealing that the useful output is being withheld.

## 2. Locate the relevant function in Ghidra

Import `player.exe` into Ghidra, accept default analysis, then use **Search → For Strings** to find:

```text
LOUSY PLAYER / diagnostic mode
```

Navigate to the string in the Listing, press `X` (or use **References → Show References To Address**), and open its sole code reference. This leads to the main VM-driving function.

The beginning of this function reconstructs the filename `symphony.wav`, reads the file, skips the conventional 44-byte WAV header, and converts each two-byte PCM sample into a 16-bit word. The function then initializes a 256-entry table of small function pointers and loops over the words.

The core interpreter behavior can be summarized as:

```c
word = samples[ip++];
dispatch = word >> 8;
argument = word & 0xff;

if (dispatch == 0x9c)
    break;
if (handler_table[dispatch] != NULL)
    handler_table[dispatch](&state, argument, &ip, samples);
```

The function-pointer table is intentionally shuffled. This is the challenge’s main obfuscation.

## 3. Recover the VM state layout

Open the short handler functions referenced by that table. One easy anchor writes a byte into a buffer:

```c
uVar1 = *(uint *)(param_1 + 0x84);
if (uVar1 < 0x80) {
    *(uint *)(param_1 + 0x84) = uVar1 + 1;
    param_1[(ulonglong)uVar1 + 4] = *param_1;
}
```

This means:

```text
param_1[0]             = accumulator A
param_1[4..0x83]       = output buffer
*(uint *)(param_1+84)  = output length
```

The handler copies the current accumulator byte into `output[output_length]` and increments the length. Rename it `OUTPUT` in Ghidra.

Repeating this process for the remaining short handlers gives the following VM instruction table. The opcode is the high byte of each 16-bit sample and the argument is its low byte.

| Opcode | Name | Effect |
|---:|---|---|
| `73` | `LOAD_A x` | `A = x` |
| `72` | `LOAD_B x` | `B = x` |
| `71` | `LOAD_I x` | `I = x` |
| `13` | `LOAD_MEM` | `A = samples[I] & 0xff` |
| `43` | `XOR_A x` | `A ^= x` |
| `52` | `ADD_I` | `A = (A + I) & 0xff` |
| `33` | `OUTPUT` | append `A` to the internal output buffer |
| `22` | `INC_I` | `I = (I + 1) & 0xff` |
| `21` | `DEC_B` | decrement `B`; remember whether it is zero |
| `03` | `JNZ rel8` | if `B != 0`, add signed `rel8` to `ip` |
| `9c` | `HALT` | stop execution |

The XOR handler is the one whose decompiler output contains the C XOR operation (`^`) between the accumulator byte and the handler argument. Participants do not need to assume XOR in advance; it is a recovered VM rule.

## 4. Understand the WAV bytecode

`symphony.wav` is a mono, 16-bit PCM WAV. Its first 80 samples are zero, so they are silent and act as no-operations because no handler is registered for opcode `00`.

The meaningful program begins at sample 80:

```text
72 <length>  LOAD_B: number of bytes to decode
71 5a        LOAD_I: encrypted data begins at sample 90

13 00        LOAD_MEM: A = low byte of samples[I]
43 a7        XOR_A: A ^= 0xa7
52 00        ADD_I: A += I
33 00        OUTPUT: save A
22 00        INC_I: advance to next encrypted byte
21 00        DEC_B: reduce bytes remaining
03 f9        JNZ: loop back while B is non-zero
9c 00        HALT
```

The data beginning at sample 90 is encrypted flag material. For the first character, the data byte is `4a` and `I` is `5a`:

```text
4a XOR a7 = ed
ed + 5a = 147 → keep the low byte → 47
47 is ASCII 'G'
```

The loop repeats once for each flag character.

## 5. Emulate the VM

Run the supplied intended solver, [`solve.py`](files/lousy-player/solve.py), from the challenge's `solution` directory:

```powershell
python solve.py
```

Optional tracing displays each non-zero instruction:

```powershell
python solve.py --trace
```

The solver parses the WAV’s RIFF chunks, validates that it is 16-bit mono PCM, then implements every recovered VM handler. Its output is:

```text
GCTF26{W0w_y0u_x0r_7ha7!}
```