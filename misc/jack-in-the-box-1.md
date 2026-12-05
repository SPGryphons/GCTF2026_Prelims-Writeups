# Jack In The Box 1

| | |
|---|---|
| **Category** | Misc |
| **Difficulty** | Easy |
| **Author** | LR |
| **Phase** | Wave 1 |

**Challenge Description:**

> Jack's guest account is revealed, can you find it?
> Connect via ssh port 22.
> Flag Format: GCTF26{...}

---

## Summary

A .pcap of a bunch of failed brute-forces.

## Solution

Filter through wireshark via ftp or tcp.port == 21
The traffic of the successful one will reveal `guest` / `password123`.
Based on the ssh ip and port number, login to the guest account
Check the directory, flag.txt should be inside.

## Flag

`GCTF26{3aSyP3aSy}`
