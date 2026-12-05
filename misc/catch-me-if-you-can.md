# Catch Me If You Can

| | |
|---|---|
| **Category** | Misc |
| **Difficulty** | Medium |
| **Author** | Alson To |
| **Phase** | Wave 1 |

**Challenge Description:**

> A developer insists their program never prints anything sensitive. Technically correct. Annoyingly smug.
>
> Can you catch the secret before it disappears?
>
> Hint: Sometimes progress means taking a break.
>
> Flag format: GCTF26{...}

---

1. Extract the challenge ZIP and open its folder in VS Code.
2. Set a breakpoint on `if (sessionValue.length > 0)`, after the value has been rebuilt.
3. Open the Command Palette and select `Debug: Create JavaScript Debug Terminal`. Run `node app.js` in that terminal.
4. When execution pauses, inspect `sessionValue` under the local variables. It contains the flag.

The program rebuilds the flag, then replaces it with `[cleared]`. The breakpoint lets you catch it before that happens.

## Flag

`GCTF26{c4ught_1n_th3_br34kp01nt}`
