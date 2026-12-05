# Crack Me If You Can

| | |
|---|---|
| **Category** | Reverse Engineering |
| **Difficulty** | Medium |
| **Author** | Chthonic Cream |
| **Phase** | Wave 1 |

**Challenge Description:**

> We recovered an internal license activation binary from an air-gapped defense workstation.
>
> The engineering department claimed their activation algorithm uses military-grade HMAC-SHA256, but our intelligence suggests things might not be quite as they appear on the surface.
>
> Can you reverse the firmware and recover the genuine activation serial key?

---

- **Category:** Reverse Engineering
- **Difficulty:** Medium
- **Author:** Chthonic Cream (`chthonic_cream`)
- **Flag:** `GCTF26{n0t_4ll_c0d3_p4th5_sp34k_truth}`

---

## 1. Challenge Overview

We are given an x86_64 stripped executable: `crackme.exe`.
When executed, it prompts for an activation license key:

```
=====================================================
   Workstation Firmware v4.12 - License Activation
=====================================================

Enter license key:
```

Entering an arbitrary string outputs:

```
[-] ERROR: Verification failed. Invalid serial key!
```

---

## 2. Initial Decompilation & Identifying the Decoys

Opening the binary in Ghidra or IDA Pro, we inspect `main` and string references in `.rodata`.

### The Decoy Trap (The Bait)

We immediately spot tempting debug strings and a fake license serial in the string table:

- `ALGORITHM: HMAC-SHA256-KDF (Standard IEEE-802.1AR)`
- `GCTF26{y0u_f3ll_f0r_th3_d3c0y_tr4p!}`
- An apparent verification function (`verify_license_checksum` / `sub_140001000`) that performs an XOR stream check against `GCTF2026_OFFICIAL_ACTIVATION_KEY_V2`.

If an automated analysis tool or AI assistant skims the decompilation without checking branch reachability, it will latch onto this function and claim the flag is the decoy string or attempt to solve the XOR keystream.

### The Opaque Predicate

Examining how this function is reached in `main()` reveals the trick:

```c
volatile unsigned int seed = 0x5F3759DF;
unsigned int opaque = ((seed * seed) + seed) & 1;
if (opaque != 0) {
    if (verify_license_checksum(buf)) {
        printf("\n[+] Decoy bypass triggered: %s\n", DECOY_SERIAL);
        return 0;
    }
}
```

Notice the algebraic condition:
$$\text{opaque} = \left( n^2 + n \right) \bmod 2 = \left( n(n + 1) \right) \bmod 2$$

For any integer $n$, one of $n$ or $n + 1$ is always even. Therefore, $n(n + 1)$ is guaranteed to be a multiple of 2, making `opaque` **strictly 0**.
The `if (opaque != 0)` branch is an **opaque predicate** guarding **dead code**. The decoy routine is physically never executed!

---

## 3. Real Core Verification (`dispatch_core_verifier`)

Tracing past the dead code branch, we find the real check:

1. The input must have a total length of 38 characters.
2. It must start with `GCTF26{` (7 characters) and end with `}` (1 character), leaving a 30-character payload.
3. The 30 characters are partitioned into 5 sequential blocks of 6 characters:
   $$B_0 = c_{0..5}, \quad B_1 = c_{6..11}, \quad B_2 = c_{12..17}, \quad B_3 = c_{18..23}, \quad B_4 = c_{24..29}$$
4. For each block, an affine matrix transformation over $\mathbb{Z}_{256}$ is applied:
   $$y_i = \left( K_i + \sum_{j=0}^{5} M_{i,j} \cdot c_{b \cdot 6 + j} \right) \bmod 256$$
5. The 30 transformed outputs are checked against a static array of 30 target bytes:

   ```
   [226, 252,  35,  21,   5, 177,
    247, 195,  55, 213, 200, 124,
    167, 133,  49,  71,  33, 208,
    189, 245,  60,  60,  39,  74,
    202,  71,   8, 139,  50,  94]
   ```

Because $\det(M) = 1047$ (which is odd and coprime to 256), the matrix $M$ is uniquely invertible modulo 256, guaranteeing a single unique solution.

---

## 4. Automated Solution with Z3

We extract $M$, $K$, and the target bytes, and formulate the system in Z3:

```python
from z3 import Solver, BitVec, BitVecVal, sat

M = [
    [8, 4, 2, 4, 8, 1],
    [5, 1, 8, 5, 4, 3],
    [1, 1, 4, 6, 5, 3],
    [4, 8, 8, 9, 8, 9],
    [5, 5, 1, 5, 7, 2],
    [7, 8, 3, 6, 6, 2]
]
SHIFT_K = [0x42, 0x17, 0x33, 0x7A, 0x5C, 0x89]
TARGETS = [
    226, 252,  35,  21,   5, 177,
    247, 195,  55, 213, 200, 124,
    167, 133,  49,  71,  33, 208,
    189, 245,  60,  60,  39,  74,
    202,  71,   8, 139,  50,  94
]

solver = Solver()
chars = [BitVec(f"c_{i}", 8) for i in range(30)]

for b in range(5):
    for i in range(6):
        acc = BitVecVal(SHIFT_K[i], 8)
        for j in range(6):
            acc += BitVecVal(M[i][j], 8) * chars[b * 6 + j]
        solver.add(acc == TARGETS[b * 6 + i])

assert solver.check() == sat
model = solver.model()
inner = "".join(chr(model[chars[i]].as_long()) for i in range(30))
print(f"GCTF26{{{inner}}}")
```

Running the solver takes ~0.2 seconds and yields:

```
GCTF26{n0t_4ll_c0d3_p4th5_sp34k_truth}
```

Entering this into the binary outputs:

```
[+] SUCCESS! Serial key accepted. Full access granted: GCTF26{n0t_4ll_c0d3_p4th5_sp34k_truth}
```
