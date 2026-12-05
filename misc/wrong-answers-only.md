# Wrong Answers Only

| | |
|---|---|
| **Category** | Misc |
| **Difficulty** | Easy |
| **Author** | Alson To |
| **Phase** | Wave 1 |

**Challenge Description:**

> The submission server crashed and part of its history was recovered. Every submission in the log was rejected.
>
> The original challenge file is gone, so this log is all that is left. Something about the failed answers looks a little too consistent.
>
> Can you figure out what they are trying to tell you?
>
> Flag format: GCTF26{...}

---

The page contains many rejected answers that look almost identical.

1. Sort the submissions by their time, from earliest to latest.
2. Use this as the original base string:

`WRONG_ANSWERS-ONLY!!`

3. For each submission, compare it with the base string.
4. Each rejected answer has one character that is different.
5. Take the different character from every row in time order.

The extracted characters spell:

`GCTF26{wr0ng_1s_r1ght}`

## Flag

`GCTF26{wr0ng_1s_r1ght}`
