# The Last Echo

| | |
|---|---|
| **Category** | Misc |
| **Difficulty** | Hard |
| **Author** | Alson To |
| **Phase** | Wave 2 |

**Challenge Description:**

> A damaged voice recorder was recovered from an abandoned underground station. Most of the recording was corrupted, but one word kept appearing: echo.
>
> The recorder manual states that a valid echo is always written in lowercase and ends with exactly one . or !. Anything else is corrupted noise.
>
> The recovered echoes are no longer in their original order. Can you figure out what message was left behind?
>
> Flag format: GCTF26{...}

---

The transcript contains a mix of valid echoes and corrupted lines.

A valid echo must:

- start with lowercase `echo`
- end with exactly one `.` or `!`

So lines like `ECHO.`, `echo?`, `echo!!`, and `Echo.` are ignored.

1. Keep only the valid `echo.` and `echo!` lines.
2. Sort them by the length of the text after `echo`, from shortest to longest.
3. For every `echo.` line, take the first character of its text.
4. For every `echo!` line, take the last character of its text.
5. Join the extracted characters together.

This gives:

`GCTF26{3ch0_0rd3r5}`

## Flag

`GCTF26{3ch0_0rd3r5}`
