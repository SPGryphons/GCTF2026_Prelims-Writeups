# Ghostwriter

| | |
|---|---|
| **Category** | Pwn |
| **Difficulty** | Medium |
| **Author** | Harun Effandi |
| **Phase** | Wave 2 |

**Challenge Description:**

> Welcome to Ghostwriter Press. We delete your embarrassing drafts and print your polished masterpieces.
> Our new memory-recycling system guarantees that nothing goes to waste. Surely that includes your secrets.

---

## Vulnerability

`delete_note()` frees the draft's 64-byte allocator block but intentionally leaves the pointer in the draft table. `edit_note()` only checks that the pointer exists, so it can still write through the stale pointer.

The allocator is a simple LIFO free stack. If draft 0 is deleted and a print job is queued immediately after, the print job reuses the same block.

```c
struct PrintJob {
    char text[48];
    void (*render)(void *job);
    unsigned long job_id;
};
```

The `render` function pointer is at offset 48 in the block.

## Exploit

1. Create draft 0.
2. Delete draft 0.
3. Queue print job 0, reusing draft 0's freed block.
4. Inspect print job 0 to leak `render_document`.
5. Compute `pie_base = leaked_render_document - render_document_offset`.
6. Compute `print_flag = pie_base + print_flag_offset`.
7. Edit deleted draft 0 with 48 bytes of padding followed by the little-endian `print_flag` address.
8. Run print job 0.

## Flag

```text
GCTF26{gh0stwrit3r_u4f_pr1nt5_4g41n}
```

## Reference Solve

The script is [`solve.py`](files/ghostwriter/solve.py).

```bash
python3 solution/solve.py --binary dist/chall --flag-path src/flag.txt
```
