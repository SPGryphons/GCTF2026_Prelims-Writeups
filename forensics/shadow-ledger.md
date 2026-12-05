# Shadow Ledger

| | |
|---|---|
| **Category** | Forensics |
| **Difficulty** | Hard |
| **Author** | Harun Effandi |
| **Phase** | Wave 1 |

**Challenge Description:**

> The finance team's Shadow Ledger workstation triggered an alert after the nightly export.
> There is no public upload endpoint, but DNS traffic looked strange.
> Recover the value that left the host.

---

## Finding the Exfiltration

The evidence archive contains host logs, browser history, and a DNS PCAP.
The browser history and incident notes point at `shadow-ledger.local`, while `host/syslog` says the `ledger-pack` process caused an unusual burst of DNS questions.

In `network/workstation_dns.pcap`, the suspicious queries use this pattern:

```text
NN.<chunk>.exfil.shadow-ledger.local
```

The `NN` label is the chunk index.

## Decoding

1. Extract all DNS query names ending in `exfil.shadow-ledger.local`.
2. Sort them by the numeric first label.
3. Join the second labels.
4. Base32-decode the joined string. Add padding if needed.
5. Find the packing phrase in `host/auth.log`:

```text
--phrase orchid
```

6. XOR the decoded bytes with `orchid`.

## Flag

```text
GCTF26{dn5_ch4nk5_l34v3_4_7r41l}
```

## Reference Solve

The script is [`solve.py`](files/shadow-ledger/solve.py).

```bash
python3 solution/solve.py dist/evidence.zip
```
