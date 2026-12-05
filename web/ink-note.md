# InkNote

| | |
|---|---|
| **Category** | Web |
| **Difficulty** | Easy |
| **Author** | Bryan |
| **Phase** | Wave 1 |

**Challenge Description:**

> A simple blog that's all...

---

1. The Apache configuration shows that the application is a CGI binary under
   `/var/www/ink-note-private/cgi-bin/`.
2. The blog includes a suggestions system with an attachment upload.
3. The attachment path is resolved relative to the suggestion directory.
4. Use path traversal together with the content-type bypass to upload the
   supplied CGI payload into the private CGI directory.
5. Request the uploaded CGI payload to download the blog binary.
6. Search the binary for the configured GCTF flag format.

The reference exploit is [`solution.py`](files/ink-note/solution.py), which uploads [`payload.sh`](files/ink-note/payload.sh).

## Flag

```text
GCTF26{ink_note_xgH5kIENMJ7KLnPM0Hwh}
```
