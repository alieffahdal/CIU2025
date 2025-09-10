#!/usr/bin/env python3
from pwn import remote, context
import re

context.log_level = "info"

def ts_sqrt(n, p):
    """Tonelli–Shanks: all square roots of n mod prime p."""
    n %= p
    if n == 0:
        return [0]
    if pow(n, (p - 1) // 2, p) != 1:
        return []
    if p % 4 == 3:
        r = pow(n, (p + 1) // 4, p)
        return sorted({r, (-r) % p})
    # p-1 = q * 2^s with q odd
    q, s = p - 1, 0
    while q % 2 == 0:
        q //= 2
        s += 1
    # find non-residue z
    z = 2
    while pow(z, (p - 1) // 2, p) != p - 1:
        z += 1
    c = pow(z, q, p)
    r = pow(n, (q + 1) // 2, p)
    t = pow(n, q, p)
    m = s
    while t != 1:
        i = 1
        t2i = pow(t, 2, p)
        while t2i != 1:
            i += 1
            t2i = pow(t2i, 2, p)
            if i >= m:
                return []
        b = pow(c, 1 << (m - i - 1), p)
        r = (r * b) % p
        t = (t * pow(b, 2, p)) % p
        c = pow(b, 2, p)
        m = i
    return sorted({r % p, (-r) % p})

def fourth_roots_mod_prime(a, p):
    """All x s.t. x^4 ≡ a (mod p) when p is prime, via two sqrt steps."""
    a %= p
    roots = []
    for y in ts_sqrt(a, p):
        roots.extend(ts_sqrt(y, p))
    roots = sorted(set(r % p for r in roots))
    return [r for r in roots if pow(r, 4, p) == a]

def egcd(a, b):
    if b == 0:
        return (a, 1, 0)
    g, x1, y1 = egcd(b, a % b)
    return (g, y1, x1 - (a // b) * y1)

def modinv(a, m):
    g, x, y = egcd(a, m)
    if g != 1:
        raise ValueError("no inverse")
    return x % m

def parse_val(name, text):
    m = re.search(rf"{name}\s*=\s*([0-9]+)", text)
    if not m:
        raise ValueError(f"Missing {name}")
    return int(m.group(1))

def solve_instance(e, c, n, modd, h1, h2):
    # hidden^4 ≡ h2 (mod modd), modd is prime => enumerate 4th roots
    roots = fourth_roots_mod_prime(h2, modd)
    if not roots:
        raise RuntimeError("No 4th roots found; unexpected.")

    for hidden in roots:
        q = hidden // n
        # z3 in [q - 2047, q], use 4096 to be safe
        for t in range(0, 1 << 12):
            z3 = q - t
            if z3 <= 1:
                continue
            z3pow8 = pow(z3, 8)
            if z3pow8 == 0:
                continue
            z2 = h1 // z3pow8  # dominant term makes this exact
            if z2 <= 1:
                continue
            if n % z2 == 0:
                z1 = n // z2
                phi = (z1 - 1) * (z2 - 1)
                d = modinv(e, phi)
                secret = pow(c, d, n)
                return secret
    raise RuntimeError("Could not solve instance")

def main():
    io = remote("202.10.42.145", 10011)

    text = io.recvuntil(b"What is the secret", drop=False, timeout=15).decode("utf-8", "ignore")
    print(text)

    e = parse_val("e", text)
    c = parse_val("c", text)
    n = parse_val("n", text)
    modd = parse_val("modd", text)
    h1 = parse_val("hint_1", text)
    h2 = parse_val("hint_2", text)

    secret = solve_instance(e, c, n, modd, h1, h2)

    io.sendline(str(secret).encode())
    out = io.recvall(timeout=10).decode("utf-8", "ignore")
    print("\n[Server output]\n", out)

    m = re.search(r"(GEMASTIK\{.*?\})", out, flags=re.DOTALL)
    if m:
        print("\n[+] FLAG:", m.group(1))
    else:
        print("\n[!] Flag not auto-detected; check output above.")

if __name__ == "__main__":
    main()
