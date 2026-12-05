# Nonce Echo

| | |
|---|---|
| **Category** | Cryptography |
| **Difficulty** | Hard |
| **Author** | Harun Effandi |
| **Phase** | Wave 1 |

**Challenge Description:**

> The signing appliance was supposed to issue tamper-proof release approvals.
> Auditors got a transcript, but one commitment echoes a little too loudly.
> Recover the release secret.

---

## Vulnerability

The transcript uses Schnorr-style signatures:

```text
R = g^k mod p
e = H(R, message) mod q
z = k + e*x mod q
```

The private key is `x`. If the nonce `k` is reused, the public commitment `R` repeats. For two signatures with the same `R`:

```text
z1 = k + e1*x mod q
z2 = k + e2*x mod q
```

Subtracting removes the nonce:

```text
z1 - z2 = (e1 - e2) * x mod q
x = (z1 - z2) * inverse(e1 - e2) mod q
```

## Solving

1. Parse `dist/transcript.json`.
2. Find two signatures with the same `R`.
3. Recompute each challenge hash `e`.
4. Recover `x`.
5. Derive `SHA256(str(x))`.
6. XOR the encrypted flag with the SHA256 counter stream.

## Flag

```text
GCTF26{r3p34t3d_n0nc35_3ch0_pr1v4t3_k3y5}
```

## Reference Solve

The script is [`solve.py`](files/nonce-echo/solve.py).

```bash
python3 solution/solve.py dist/transcript.json
```
