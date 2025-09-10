#!/usr/bin/env python3
# -*- coding: utf-8 -*-

import json
import time
import argparse
import ast
from pwn import remote

# --------------- Math helpers ---------------

def egcd(a, b):
    if b == 0:
        return (1, 0, a)
    x, y, g = egcd(b, a % b)
    return (y, x - (a // b) * y, g)

def pow_signed(base, exp, mod):
    """Modular exponent with support for negative exponent."""
    if exp >= 0:
        return pow(base, exp, mod)
    inv = pow(base, -1, mod)  # Python 3.8+ supports modular inverse in pow
    return pow(inv, -exp, mod)

def recover_a_list(n, ee1, e1, ee2, e2):
    """Recover a[i] from two cheese outputs (same session a,b)."""
    a = []
    for idx, (r1, y1, r2, y2) in enumerate(zip(ee1, e1, ee2, e2)):
        u, v, g = egcd(r1, r2)
        if g != 1:
            raise ValueError(f"gcd(ee1[{idx}], ee2[{idx}]) != 1 (={g}), rare case not handled.")
        ai = (pow_signed(y1, u, n) * pow_signed(y2, v, n)) % n
        a.append(ai)
    return a

# --------------- IO helpers ---------------

def recv_until_tuple(conn, prompt=b'(', timeout=5.0):
    """
    Accumulate lines until a balanced Python tuple-like string is received,
    then parse with ast.literal_eval.
    """
    conn.settimeout(timeout)
    buf = b""
    depth = 0
    started = False
    while True:
        line = conn.recvline()
        if not line:
            raise EOFError("Connection closed while reading tuple.")
        # Start capturing when first '(' appears
        if not started:
            if b'(' in line:
                started = True
        if started:
            buf += line
            depth += line.count(b'(') - line.count(b')')
            if depth <= 0:
                break
    # Convert bytes to str, strip, and parse
    txt = buf.decode().strip()
    # Some servers print the tuple all in one line; this handles both
    try:
        tup = ast.literal_eval(txt)
    except Exception as e:
        raise ValueError(f"Failed to parse tuple via literal_eval.\nRaw:\n{txt}\nError: {e}")
    return tup

def read_n(conn):
    """
    Read the line that contains 'n = ' and parse big integer n.
    """
    conn.recvuntil(b"n = ")
    line = conn.recvline().strip().decode()
    # Line should be a big integer
    n = int(line)
    return n

def read_prompt_and_send(conn, s):
    """
    Wait for '> ' prompt and send a line.
    """
    conn.sendlineafter(b"> ", s.encode())

# --------------- Main collector ---------------

def collect_sessions(host, port, num_sessions, delay_between_sessions=0.05, per_session_timeout=5.0, outfile="sessions.json"):
    """
    Connect to the challenge, read n, and collect num_sessions sessions.
    Each session: 2x 'cheese' (same a,b) -> reconstruct a[i] -> store A[i], s, ch.
    Automatically reset (a,b) between sessions by sending a non-'cheese' input.
    """
    print(f"[+] Connecting to {host}:{port}")
    r = remote(host, port)

    # Read modulus n
    n = read_n(r)
    print(f"[+] Got n ({len(str(n))} digits).")

    sessions = []
    # Collect sessions
    for t in range(num_sessions):
        print(f"\n[+] Session {t+1}/{num_sessions}: requesting 2x 'cheese'...")

        # First cheese
        read_prompt_and_send(r, "cheese")
        ch1, ee1, s1, e1 = recv_until_tuple(r, timeout=per_session_timeout)
        # Sanity check types
        if not (isinstance(ch1, int) and isinstance(s1, int) and isinstance(ee1, list) and isinstance(e1, list) and len(ee1) == len(e1) == 16):
            raise ValueError("Invalid 'cheese' tuple structure (first).")

        # Second cheese (same a,b)
        read_prompt_and_send(r, "cheese")
        ch2, ee2, s2, e2 = recv_until_tuple(r, timeout=per_session_timeout)

        # Validate same (a,b) session: s & ch must match
        if ch1 != ch2 or s1 != s2:
            print("[!] Warning: ch or s mismatch between the two 'cheese' calls. Retrying this session...")
            # Try to resync by resetting and continuing
            read_prompt_and_send(r, "x")  # reset a,b
            time.sleep(delay_between_sessions)
            continue

        # Recover a[i]
        try:
            a_list = recover_a_list(n, ee1, e1, ee2, e2)
        except Exception as ex:
            print(f"[!] Recover a[i] failed on session {t+1}: {ex}")
            # Resync and continue
            read_prompt_and_send(r, "x")
            time.sleep(delay_between_sessions)
            continue

        # Verify (optional but recommended)
        ok1 = all(pow(a_list[i], ee1[i], n) == e1[i] for i in range(16))
        ok2 = all(pow(a_list[i], ee2[i], n) == e2[i] for i in range(16))
        if not (ok1 and ok2):
            print("[!] a[i] verification failed; skipping this session.")
            read_prompt_and_send(r, "x")
            time.sleep(delay_between_sessions)
            continue

        # Reduce mod ch for the linear equation
        A = [ai % ch1 for ai in a_list]

        # Record the session (store both raw and derived for debugging/flexibility)
        sessions.append({
            "ch": ch1,
            "s": s1,
            "A": A,
            "raw": {
                "ee1": ee1, "e1": e1,
                "ee2": ee2, "e2": e2
            }
        })

        print(f"[+] Session {t+1} captured. ch={ch1} s={s1}")
        # Reset a,b for next session unless last
        if t != num_sessions - 1:
            read_prompt_and_send(r, "x")  # anything not 'cheese' triggers gen_a_b(key)
            time.sleep(delay_between_sessions)

    r.close()

    # Write to file
    out = {
        "timestamp": int(time.time()),
        "host": host,
        "port": port,
        "n": n,                # modulus for THIS connection
        "sessions": sessions   # list of per-session dicts
    }
    with open(outfile, "w") as f:
        json.dump(out, f, indent=2)
    print(f"\n[+] Done. Wrote {len(sessions)} sessions to {outfile}")

# --------------- CLI ---------------

if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Collector for 'Common and Well-known' CTF challenge")
    parser.add_argument("--host", default="202.10.42.145", help="Server host")
    parser.add_argument("--port", type=int, default=10002, help="Server port")
    parser.add_argument("--sessions", type=int, default=20, help="Number of sessions to collect")
    parser.add_argument("--outfile", default="sessions.json", help="Output JSON filename")
    parser.add_argument("--delay", type=float, default=0.05, help="Delay between sessions (seconds)")
    parser.add_argument("--timeout", type=float, default=5.0, help="Per-read timeout (seconds)")
    args = parser.parse_args()

    collect_sessions(
        host=args.host,
        port=args.port,
        num_sessions=args.sessions,
        delay_between_sessions=args.delay,
        per_session_timeout=args.timeout,
        outfile=args.outfile
    )
