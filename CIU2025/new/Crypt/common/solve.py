#!/usr/bin/env python3
# collect_sessions.py
# Usage: python3 collect_sessions.py --host 202.10.42.145 --port 10002 --sessions 40 --per_session 25 --out sessions.json

import argparse, json, time
from pwn import remote

def xgcd(a,b):
    if b==0: return a,1,0
    g,x1,y1 = xgcd(b, a % b)
    return g, y1, x1 - (a//b)*y1

def bezout_coeffs(es):
    coeffs = [1]
    cur = es[0]
    for k in range(1, len(es)):
        s,t,g = xgcd(cur, es[k])
        coeffs = [c*s for c in coeffs] + [t]
        cur = g
    return coeffs, cur

def recover_a_from_lists(ee_list, e_list, n):
    import math
    L = len(ee_list)
    for take in range(2, L+1):
        g = 0
        for v in ee_list[:take]:
            g = math.gcd(g, v)
        if g == 1:
            coeffs, _ = bezout_coeffs(ee_list[:take])
            res = 1
            for ev, c in zip(e_list[:take], coeffs):
                if c < 0:
                    inv = pow(ev, -1, n)  # uses pow modular inverse in py3.8+
                    res = (res * pow(inv, -c, n)) % n
                else:
                    res = (res * pow(ev, c, n)) % n
            return res
    return None

def collect(host, port, sessions=40, per_session=25, out="sessions.json"):
    r = remote(host, port, timeout=10)
    # read until line "n = ..."
    line = r.recvline(timeout=5).decode()
    assert "n =" in line
    n = int(line.split("=",1)[1].strip())
    print("[*] n =", n)
    r.recvuntil(b"> ")

    sessions_list = []
    for sid in range(sessions):
        print(f"[*] Session {sid+1}/{sessions}: collecting {per_session} cheese outputs")
        samples = []
        for k in range(per_session):
            r.sendline(b"cheese")
            # wait for tuple line
            line = r.recvline(timeout=6).decode()
            while not line.strip().startswith("("):
                line = r.recvline(timeout=6).decode()
            tup = eval(line.strip())   # safe-ish: server returns Python tuple text
            samples.append(tup)
            time.sleep(0.03)
        ch, ee_sample, s_val, e_sample = samples[0]
        keylen = len(ee_sample)
        a_vals = []
        for idx in range(keylen):
            ee_list = [samples[j][1][idx] for j in range(len(samples))]
            e_list  = [samples[j][3][idx] for j in range(len(samples))]
            a = recover_a_from_lists(ee_list, e_list, n)
            if a is None:
                raise SystemExit(f"Failed to recover a for index {idx}. Increase per_session or check network.")
            a_vals.append(a)
        sessions_list.append({"ch": ch, "s": s_val, "a": a_vals})
        # force regen of a,b by sending non-cheese command, then wait for prompt
        r.sendline(b"regen")
        r.recvuntil(b"> ")
    r.close()
    with open(out, "w") as f:
        json.dump({"n": n, "sessions": sessions_list}, f, indent=2)
    print("[*] saved", out)
    return out

if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--host", default="202.10.42.145")
    ap.add_argument("--port", default=10002, type=int)
    ap.add_argument("--sessions", default=30, type=int)
    ap.add_argument("--per_session", default=25, type=int)
    ap.add_argument("--out", default="sessions.json")
    args = ap.parse_args()
    collect(args.host, args.port, args.sessions, args.per_session, args.out)
