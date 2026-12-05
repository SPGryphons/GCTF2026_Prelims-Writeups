# Boarding Pass

| | |
|---|---|
| **Category** | Misc |
| **Difficulty** | Easy |
| **Author** | Doubleraptor |
| **Phase** | Wave 1 |

**Challenge Description:**

> I found this file that has a boarding pass for a Meridian Air flight. If you retreive the boarding pass for me, I'll reward you with the flag :D.

---

## Solution

The provided `.pkpass` file is a ZIP archive. Rename a copy to `meridian-air-mr026.zip` and extract it, or open it directly with an archive utility.

Open `boarding-pass.svg` in a browser or image viewer. The booking reference printed on the boarding pass is the flag:

`GCTF26{Z1p_17!}`

The other extracted files are airline-themed supporting materials. The `.pkpass` is an unsigned archive, not a functional Apple Wallet pass.
