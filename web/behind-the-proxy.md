# Behind The Proxy

| | |
|---|---|
| **Category** | Web |
| **Difficulty** | Easy |
| **Author** | GCTF Challenge Team |
| **Phase** | Wave 1 |

**Challenge Description:**

> Northstar Systems says its diagnostics console is only available to trusted infrastructure. Maybe the server trusts more than it should.

---

## Intended path

1. Visit the homepage and review the public status message.
2. Check `/robots.txt`.
3. Notice that `/diagnostics` is disallowed.
4. Visit `/diagnostics` and receive an HTTP 403 response.
5. Inspect the denied page and response headers. The proxy and original-source hints point toward common reverse-proxy forwarding headers.
6. Send the loopback address in `X-Forwarded-For`:

   ```sh
   curl -H "X-Forwarded-For: 127.0.0.1" http://HOST:PORT/diagnostics
   ```

7. Read the internal status entries and notice `/diagnostics/audit`.
8. Request the audit endpoint with the same header:

   ```sh
   curl -H "X-Forwarded-For: 127.0.0.1" http://HOST:PORT/diagnostics/audit
   ```

9. Read the recovery token from the audit log to obtain the flag.

## Vulnerability

The server uses a client-controlled `X-Forwarded-For` value to decide whether a request originated internally. Because a client can supply this header directly, an external user can claim to be `127.0.0.1`.

The comparison is deliberately exact. Other addresses, `localhost`, and comma-separated proxy chains do not pass the check.

## Flag

```text
GCTF26{b3h1nd_th3_pr0xy_u_g0T_it!}
```
