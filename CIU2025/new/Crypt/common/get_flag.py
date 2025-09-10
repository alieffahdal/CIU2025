#!/usr/bin/env python3
# -*- coding: utf-8 -*-

import ast
import time
from pwn import remote
from Crypto.Cipher import AES
from Crypto.Util.Padding import unpad
from binascii import unhexlify
from sympy import isprime

# ---------- helpers reused from collector/solver ----------

def egcd(a, b):
    if b == 0:
        return (1, 0, a)
    x, y, g = egcd(b, a % b)
    return (y, x - (a//b)*y, g)

def pow_signed(base, exp, mod):
    if exp >= 0:
        return pow(base, exp, mod)
    inv = pow(base, -1, mod)
    return pow(inv, -exp, mod)

def recv_until_tuple(conn, timeout=5.0):
    conn.settimeout(timeout)
    buf = b""
    depth = 0
    started = False
    while True:
        line = conn.recvline()
        if not line:
            raise EOFError("Connection closed while reading tuple.")
        if not started and b'(' in line:
            started = True
        if started:
            buf += line
            depth += line.count(b'(') - line.count(b')')
            if depth <= 0:
                break
    txt = buf.decode().strip()
    return ast.literal_eval(txt)

def read_n(conn):
    conn.recvuntil(b"n = ")
    return int(conn.recvline().strip())

def get_two_cheeses(conn, timeout=5.0):
    # send 'cheese' twice, return (ch, s, ee1,e1, ee2,e2)
    conn.sendlineafter(b"> ", b"cheese")
    ch1, ee1, s1, e1 = recv_until_tuple(conn, timeout=timeout)
    conn.sendlineafter(b"> ", b"cheese")
    ch2, ee2, s2, e2 = recv_until_tuple(conn, timeout=timeout)
    if ch1 != ch2 or s1 != s2:
        raise ValueError("ch/s mismatch between two cheeses (unexpected).")
    return ch1, s1, ee1, e1, ee2, e2

def recover_a_list(n, ee1, e1, ee2, e2):
    a = []
    for r1, y1, r2, y2 in zip(ee1, e1, ee2, e2):
        u, v, g = egcd(r1, r2)
        assert g == 1
        ai = (pow_signed(y1, u, n) * pow_signed(y2, v, n)) % n
        a.append(ai)
    return a

def symm(x, mod):
    x %= mod
    if x > mod // 2:
        x -= mod
    return x
def solve_key_live(ch, A_list, s_list, restarts=60, iters=50, seed=1337, verbose=False):
    # Build Alpha,Beta like in offline solver
    inv16 = pow(16, -1, ch)
    Alpha = [ [(a*inv16) % ch for a in A] for A in A_list ]
    Beta  = [ (s*inv16) % ch for s in s_list ]

    T = len(A_list)
    chf = float(ch)
    C_low, C_high = 2**31, 2**32
    C = (C_low + C_high) / 2.0

    A_mat = [[symm(alpha_i, ch)/chf for alpha_i in row] for row in Alpha]
    bvec = [ (beta - C)/chf for beta in Beta ]

    import numpy as np
    rng = np.random.default_rng(seed)

    def ls_k(A, y):
        A_np = np.array(A, dtype=float)
        y_np = np.array(y, dtype=float)
        k, *_ = np.linalg.lstsq(A_np, y_np, rcond=None)
        return k

    def score(k_int):
        ok = okp = 0
        for t in range(T):
            total = 0
            for i in range(16):
                total = (total + (Alpha[t][i] * k_int[i])) % ch
            b_t = (Beta[t] - total) % ch
            if (b_t >= C_low) and (b_t < C_high):
                ok += 1
                if isprime(b_t):
                    okp += 1
        return ok, okp

    best = (-1,-1)
    best_k = None
    for r in range(restarts):
        k = rng.uniform(0,255,size=16)
        for it in range(iters):
            # m_t = round(sum a_ti k_i - bvec_t)
            m = []
            for t in range(T):
                val = float(sum(A_mat[t][i]*k[i] for i in range(16)) - bvec[t])
                m.append(int(round(val)))
            y = [bvec[t] + m[t] for t in range(T)]
            k = ls_k(A_mat, y)
            k = np.clip(k, 0.0, 255.0)
        k_int = [int(round(x)) for x in k.tolist()]
        ok, okp = score(k_int)
        if verbose:
            print(f"[live restart {r+1}] window_ok={ok}/{T} prime_ok={okp}/{T}")
        sc = (okp, ok)
        if sc > best:
            best = sc
            best_k = k_int
            if ok == T and okp == T:
                break
    return bytes(best_k)

def decrypt_flag(key_bytes, iv_hex, ct_hex):
    iv = unhexlify(iv_hex.strip())
    ct = unhexlify(ct_hex.strip())
    aes = AES.new(key_bytes, AES.MODE_CBC, iv)
    pt = unpad(aes.decrypt(ct), AES.block_size)
    return pt

if __name__ == "__main__":
    HOST = "202.10.42.145"
    PORT = 10002
    SESSIONS = 20
    DELAY = 0.02

    print(f"[+] Connect {HOST}:{PORT}")
    r = remote(HOST, PORT)
    n = read_n(r)
    print(f"[+] n read.")

    A_list = []
    s_list = []
    ch_global = None

    for t in range(SESSIONS):
        ch, s, ee1, e1, ee2, e2 = get_two_cheeses(r)
        if ch_global is None:
            ch_global = ch
        else:
            assert ch_global == ch, "ch changed unexpectedly."
        a_list = recover_a_list(n, ee1, e1, ee2, e2)
        # verify
        assert all(pow(a_list[i], ee1[i], n) == e1[i] for i in range(16))
        assert all(pow(a_list[i], ee2[i], n) == e2[i] for i in range(16))
        A_row = [ai % ch for ai in a_list]
        A_list.append(A_row)
        s_list.append(s)
        print(f"[+] Session {t+1}/{SESSIONS} captured.")
        if t != SESSIONS-1:
            r.sendlineafter(b"> ", b"x")  # reset a,b for next session
            time.sleep(DELAY)

    print("[+] Solving key...")
    key = solve_key_live(ch_global, A_list, s_list, restarts=80, iters=60, verbose=False)
    print("[+] Key hex:", key.hex())

    # Ask for flag in SAME connection
    r.sendlineafter(b"> ", b"flag")
    iv_hex = r.recvline().decode().strip()
    ct_hex = r.recvline().decode().strip()
    r.close()

    flag = decrypt_flag(key, iv_hex, ct_hex)
    print("[+] FLAG:", flag.decode(errors="ignore"))
