# Dead Drop

| | |
|---|---|
| **Category** | Pwn |
| **Difficulty** | Hard |
| **Author** | Harun Effandi |
| **Phase** | Wave 1 |

**Challenge Description:**

> Dead Drop is a premium courier for secrets nobody should ever read twice.
> Seal a drop, schedule delivery, and trust our logistics pipeline.
> Nothing leaks. Nothing overlaps. Nothing comes back from the dead.

---

## Vulnerabilities

The challenge has two bugs that need to be chained.

First, `edit_drop()` allows writing exactly 72 bytes into `drop->data`, then appends a null terminator:

```c
drop->data[len] = '\0';
```

Since `drop->data` is 72 bytes long and sits at the end of the 96-byte block, `len == 72` writes one null byte into the next block. The first byte of a `Drop` is its `sealed` field.

Second, `delete_drop()` frees the block but leaves the stale pointer in the drop table. `edit_drop()` checks the pointer and `sealed` byte, not whether the drop is still live. If the freed block is reused for a `CourierJob`, the stale drop pointer can modify the live job.

## Exploit

1. Create drop 0 and drop 1 in adjacent allocator blocks.
2. Seal drop 1.
3. Edit drop 0 with 72 bytes, causing the off-by-one null byte to clear drop 1's `sealed` field.
4. Delete drop 1. The receipt pointer remains.
5. Create courier job 0 with an empty title. The LIFO allocator reuses drop 1's block, and the empty title keeps the stale `sealed` byte clear.
6. Inspect job 0 to leak `courier_normal`.
7. Compute `pie_base = leaked_courier_normal - courier_normal_offset`.
8. Compute `print_flag = pie_base + print_flag_offset`.
9. Edit stale drop 1. Since `Drop.data` starts at offset 24 and `CourierJob.handler` is at offset 32, write 8 bytes of padding followed by the `print_flag` address.
10. Dispatch job 0.

## Flag

```text
GCTF26{d34d_dr0p_nulls_unse4l_d00rs}
```

## Reference Solve

The script is [`solve.py`](files/dead-drop/solve.py).

```bash
python3 solution/solve.py --binary dist/chall --flag-path src/flag.txt
```
