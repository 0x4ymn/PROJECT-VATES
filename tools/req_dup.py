#!/usr/bin/env python3
"""
req_dup — req.py's twin for DUPLICATE and strictly-ordered HTTP headers.

WHY IT EXISTS
Almost every HTTP client keeps headers in a dict, so it physically cannot send
two header fields with the same name. That is not a small gap: it makes a whole
bug class untestable, and — worse — it makes the result look like a clean
negative when nothing was ever tested.

What it unlocks: header pollution against a multi-layer stack. When a request
crosses CDN -> gateway -> application, each layer may resolve a duplicated
header differently (first-wins, last-wins, or joined with ", "). If the layer
that VALIDATES a header reads a different instance than the layer that ACTS on
it, the validation is bypassable. You cannot test that with a dict.

    condition: refreshProducts()      <- the validator sees this, says OK
    condition: mergeCarts(session)    <- the backend acts on this

Also reaches: duplicate Host, Content-Length/Transfer-Encoding ordering,
X-Forwarded-For stacking, duplicate Authorization, and header-order fingerprints.

INSTRUMENT SELF-TEST — run it before you believe any negative from this tool:
    req_dup.py --selftest
It fires at a local listener, prints the raw bytes, and asserts the duplicates
survived to the wire. No target traffic. If duplicates collapse, every null this
tool produces is an instrument fault, not a result.

Same guarantees as req.py: scope refusal, the machine-wide pacer, the mandatory
researcher header, Chrome TLS impersonation, evidence logging.

USAGE
  req_dup.py <url> [-X METHOD] [-H 'K: V']... [-d BODY] [--api] [--origin O]
  -H may repeat the SAME key. Order is preserved exactly as given.
"""
from __future__ import annotations

import os
import socket
import sys
import threading
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from req import build_argparser, headers_for, send   # noqa: E402

try:
    from curl_cffi import requests
except ImportError:
    sys.exit("curl_cffi is required: pip install curl_cffi")

SELFTEST_PORT = 18799


def selftest() -> int:
    cap: list[str] = []

    def serve(port: int) -> None:
        s = socket.socket()
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        s.bind(("127.0.0.1", port))
        s.listen(1)
        c, _ = s.accept()
        c.settimeout(3)
        data = b""
        try:
            while b"\r\n\r\n" not in data:
                chunk = c.recv(4096)
                if not chunk:
                    break
                data += chunk
        except Exception:
            pass
        cap.append(data.decode("latin1"))
        c.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
        c.close()
        s.close()

    threading.Thread(target=serve, args=(SELFTEST_PORT,), daemon=True).start()
    time.sleep(0.3)
    probe = [("X-Vates-Selftest", "1"),
             ("session", "AAAA"), ("session", "BBBB"),
             ("condition", "first"), ("condition", "second")]
    try:
        requests.get(f"http://127.0.0.1:{SELFTEST_PORT}/selftest",
                     headers=probe, timeout=5, impersonate="chrome")
    except Exception:
        pass
    time.sleep(0.5)

    raw = cap[0] if cap else ""
    print(raw or "(nothing captured)")
    low = raw.lower()
    ns, nc = low.count("\nsession:"), low.count("\ncondition:")
    print(f"=== session lines: {ns}   condition lines: {nc} ===")
    if ns == 2 and nc == 2:
        print("SELFTEST PASS — duplicate headers survive to the wire.")
        return 0
    print("SELFTEST FAIL — duplicates collapsed. "
          "Treat every null from this tool as an instrument fault.")
    return 2


def main() -> None:
    if "--selftest" in sys.argv:
        sys.exit(selftest())
    p = build_argparser("req_dup.py")
    a = p.parse_args()
    # headers_for already returns an ordered list; -H entries are APPENDED,
    # never used to overwrite, so repeating a key produces a real duplicate.
    send(a, headers_for(a.url, a.H, a.origin, api=a.api), tool="req_dup")


if __name__ == "__main__":
    main()
