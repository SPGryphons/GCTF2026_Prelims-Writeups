# Facet 97

| | |
|---|---|
| **Category** | Cryptography |
| **Difficulty** | Hard |
| **Author** | Ray Water |
| **Phase** | Wave 2 |

**Challenge Description:**

> A custom low-degree Boolean oracle exposes four cube sums under chosen maintenance keys, while its 96-bit production key remains sealed. Recover both key banks from a catalogue of 160 candidate cubes.

---

## Overview

For each public facet the device XORs four Boolean outputs over every vertex of a selected public-variable cube. Maintenance mode permits these sums under keys we choose; production mode performs the same operation under one unknown 96-bit key.

The attack is:

1. identify cube/lane pairs whose superpolynomials are affine in the key;
2. learn each affine polynomial with the zero key and 96 basis keys;
3. solve the globally affine equations, which reveal only the low 64-bit bank;
4. condition maintenance keys on that bank and repeat over the high 32-bit bank;
5. solve both systems over GF(2).

Run the reference solver, [`solve.py`](files/facet-97/solve.py), with:

```bash
python3 solve.py HOST PORT
```

## 1. Why a cube sum exposes a superpolynomial

Write an output bit in algebraic normal form as a polynomial over GF(2):

```text
F(k, v) = XOR of products of secret key bits k and public bits v
```

Let `I` be the public bit positions listed by a facet. The sweep computes:

```text
S_I(k) = XOR F(k, v)
         over all assignments to the bits in I
```

Any monomial missing at least one variable from `I` occurs an even number of times and cancels. Only monomials containing every cube variable survive. The remaining function of the secret variables is the cube's superpolynomial.

The catalogue is curated: some resulting superpolynomials are affine, many are nonlinear, and some are constant or dependent. The descriptor alone does not reveal which case applies.

## 2. Detecting affine candidates

An affine Boolean function has the form:

```text
S(k) = c XOR <a, k>
```

It obeys the constant-aware BLR identity:

```text
S(x) XOR S(y) XOR S(x XOR y) XOR S(0) = 0
```

For every facet, request `S(0)` and test this identity on many deterministic random pairs. Perform the test separately for all four bits of `sums`.

Testing only one or two pairs is unsafe: a nonlinear candidate can agree by chance. The reference exploit uses 24 pairs and stops early once all four lanes of a facet have failed.

## 3. Learning the 97 affine values

For a lane which survives the tests, the constant is simply:

```text
c = S(0)
```

Let `e_i` be the 96-bit key with only bit `i` set. Then:

```text
a_i = S(e_i) XOR c
```

The constant plus 96 coefficients are the title's “97th facet.” Store the coefficients as a 96-bit integer mask. A zero mask is a constant decoy and provides no information.

## 4. First-stage production equations

Production mode returns `S(k*)` for the sealed key `k*`. Therefore:

```text
<a, k*> = S(k*) XOR c
```

Each accepted cube/lane pair gives one binary linear equation. Insert masks into an incremental GF(2) basis. Constant and dependent rows disappear. This first system deliberately stops at rank 64 and touches only key bits 0–63.

## 5. Conditional high-bank cubes

Recover the low bank, then repeat the affinity search on a smaller affine subspace. Every training key now has the recovered low 64 bits fixed while only high bits 64–95 vary. Several superpolynomials that were globally quadratic contain products of a low-bank parity and a high-bank parity. Once the low bank is fixed, that first parity is a constant, so these functions become affine in the 32 unknown high bits.

Use the same BLR identity with keys `low XOR (h << 64)`. Learn coefficients with the 32 high-bank basis vectors, compare against target sums, and build a second rank-32 system. Ordinary quadratic decoys remain nonlinear even on this subspace and fail the tests.

## 6. Gaussian elimination and bit order

Represent a row by a 96-bit coefficient mask and a one-bit right-hand side. XOR rows sharing a pivot, retaining one row per highest set bit. At full rank, back-substitute from low pivot to high pivot.

Solve the rank-64 and rank-32 bases independently, then combine them. The protocol defines key bit 0 as the least-significant bit of the big-endian 96-bit hexadecimal integer. Respecting that distinction matters when creating the basis keys and serializing the recovered value.

Submit the recovered key with `redeem` to obtain:

```text
GCTF26{m0b1u5_h4rv35t5_th3_sup3rp0ly}
```
