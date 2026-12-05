# Residue of Trust

| | |
|---|---|
| **Category** | Cryptography |
| **Difficulty** | Hard |
| **Author** | Ray Water |
| **Phase** | Wave 2 |

**Challenge Description:**

> Twenty retired hardware tokens, damaged modular diagnostics, and one ownerless recovery capsule remain. Determine which legacy device can still open it.

---

## 1. Fingerprint the legacy keys

Let

```text
M = product of all primes through 167
g = 65537
```

Legacy primes have the form `k*M + g^a mod M`. Test subgroup membership modulo
each small prime dividing `M`. Exactly two of the twenty RSA moduli have the
ROCA fingerprint; neither is identified as the capsule owner.

## 2. Repair each corrupted diagnostic

For each fingerprinted device, the exponent page is represented by nine
pairwise-coprime CRT shards, exactly six of which are correct. Enumerate all
six-shard subsets. Reconstruct a candidate with CRT, reject it if it exceeds
`diagnostic_page_bound`, and count agreement against all nine shards.

The unique value agreeing with at least six shards is

```text
page = cycle >> unknown_cycle_bits
```

This is bounded error-tolerant CRT, not a guess about which exports broke.

## 3. Factor both ROCA keys

For each page and every missing low-cycle value, update

```text
residue = g^cycle mod M
```

If `p = k*M + residue`, then `k` is a small root modulo the unknown factor `p`
of the monic polynomial

```text
f(x) = x + residue * M^(-1) mod N
```

Use univariate Coppersmith with `beta=0.5` and

```text
X = ceil(2*sqrt(N)/M)
```

For each root, test `gcd(root*M + residue, N)`. Repeat for both fingerprinted
devices; merely finding a ROCA factor does not identify the target.

## 4. Authenticate the capsule owner

Derive each RSA private exponent and decrypt the capsule as an unsigned
big-endian integer. A valid record has

```text
ROT2 || 00 || flag_length(2 bytes) || flag || SHA256(prefix)[:16]
```

Only one factored key produces valid magic, length, and digest. Its flag is

```text
GCTF26{pr1m3s_fr0m_4_t1ny_0rb1t}
```

The complete implementation is [`solve.sage`](files/residue-of-trust/solve.sage).
