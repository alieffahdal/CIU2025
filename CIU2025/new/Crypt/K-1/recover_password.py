# recover_password.py
from fractions import Fraction
from math import gcd
from functools import reduce
from typing import List, Tuple
import sys

def lcm(a, b):
    return a // gcd(a, b) * b

def parse_input():
    
    k = 28
    (123456789012345, 9876543210987654321)
    (234567890123456, 8765432109876543210)
    ...
   
    import re
    data = sys.stdin.read().strip()
    if not data:
        raise ValueError("Provide input on stdin")
    # find k
    m = re.search(r'k\s*=\s*(\d+)', data)
    if not m:
        # try plain "k = 28" or "k=28" printed line
        lines = data.splitlines()
        for line in lines:
            if line.strip().startswith("k"):
                try:
                    k = int(line.split('=')[-1].strip())
                    break
                except:
                    pass
        else:
            raise ValueError("Couldn't parse k")
    else:
        k = int(m.group(1))
    # find all tuples
    tuples = re.findall(r'\(\s*([0-9]+)\s*,\s*([0-9]+)\s*\)', data)
    if not tuples:
        # fallback: maybe printed as "x, y" per line
        tuples_alt = re.findall(r'([0-9]+)\s*,\s*([0-9]+)', data)
        tuples = tuples_alt
    shares = [(int(x), int(y)) for x, y in tuples]
    return k, shares

def solve_linear_system_frac(A: List[List[int]], b: List[int]) -> List[Fraction]:
    """ Solve Ax = b with fractions using Gaussian elimination.
        A is n x n matrix (list of lists), b length n. Returns x as Fractions.
    """
    n = len(A)
    # build augmented matrix with Fractions
    M = [[Fraction(A[i][j]) for j in range(n)] + [Fraction(b[i])] for i in range(n)]
    # Gaussian elimination
    for i in range(n):
        # find pivot
        pivot = i
        for r in range(i, n):
            if M[r][i] != 0:
                pivot = r
                break
        if M[pivot][i] == 0:
            raise ValueError("Singular matrix (unexpected for random x's)")
        # swap
        if pivot != i:
            M[i], M[pivot] = M[pivot], M[i]
        # normalize row i
        fac = M[i][i]
        M[i] = [v / fac for v in M[i]]
        # eliminate others
        for r in range(n):
            if r == i:
                continue
            fac = M[r][i]
            if fac != 0:
                M[r] = [M[r][c] - fac * M[i][c] for c in range(n + 1)]
    # extract solution
    return [M[i][-1] for i in range(n)]

def combine_crt(a1, m1, a2, m2):
    """ Combine x ≡ a1 (mod m1) and x ≡ a2 (mod m2).
        Return (a, m) or raise ValueError if no solution.
    """
    g = gcd(m1, m2)
    if (a2 - a1) % g != 0:
        raise ValueError("No CRT solution")
    # solve using formula
    m = m1 // g * m2
    # find inv of (m1/g) mod (m2/g)
    def egcd(a,b):
        if b==0:
            return (1,0,a)
        x,y,gc = egcd(b, a%b)
        return (y, x - (a//b)*y, gc)
    inv = pow(m1//g, -1, m2//g)
    t = ((a2 - a1)//g * inv) % (m2//g)
    res = (a1 + m1 * t) % m
    return res, m

def recover_secret(k: int, shares: List[Tuple[int,int]]):
    d = k - 1  # degree
    if len(shares) != d:
        print(f"Warning: expected {d} shares, got {len(shares)}. Continuing with available shares.")
    # Build matrix A (d x d) with A[j][i-1] = x_j^i  for i=1..d
    xs = [x for (x, _) in shares]
    ys = [y for (_, y) in shares]
    n = len(xs)
    if n == 0:
        raise ValueError("No shares")
    A = [[pow(xs[row], col+1) for col in range(n)] for row in range(n)]
    b = ys[:]  # note: b currently y, equation: A*a = y - s*1
    # compute u = A^{-1} * y and v = A^{-1} * 1
    u = solve_linear_system_frac(A, b)
    v = solve_linear_system_frac(A, [1]*n)
    # For each component require: u_i - s*v_i ∈ Z  =>  s*v_i ≡ u_i (mod 1)
    congr = None  # tuple (residue, modulus)
    for ui, vi in zip(u, v):
        # express both as fractions with common denom L
        Li = lcm(ui.denominator, vi.denominator)
        Pi = vi.numerator * (Li // vi.denominator)   # integer
        Ri = ui.numerator * (Li // ui.denominator)   # integer
        # condition: s * Pi ≡ Ri (mod Li)
        Mi = Li
        Ai = Pi % Mi
        Bi = Ri % Mi
        # reduce modulo gcd
        g = gcd(Ai, Mi)
        if Bi % g != 0:
            raise ValueError("No solution for congruence; likely parsing error or corrupted shares.")
        # normalize: divide eq by g
        Ai2 = Ai // g
        Bi2 = Bi // g
        Mi2 = Mi // g
        # invert Ai2 mod Mi2 if needed
        if Mi2 == 1:
            res = (0, 1)
        else:
            inv = pow(Ai2, -1, Mi2)
            sol = (Bi2 * inv) % Mi2
            # actual congruence modulus is Mi2
            res = (sol, Mi2)
        # combine with global CRT
        if congr is None:
            congr = res
        else:
            congr = combine_crt(congr[0], congr[1], res[0], res[1])
    if congr is None:
        raise ValueError("No congruence formed")
    residue, modulus = congr
    # final candidate s are residue + t*modulus; we want 0 <= s < 1_000_000
    candidates = []
    for t in range((1_000_000 // modulus) + 2):
        s = residue + t * modulus
        if 0 <= s < 1_000_000:
            candidates.append(s)
    # verify candidates by solving for integer coefficients and matching bit-length (optional)
    valid = []
    for s in candidates:
        rhs = [y - s for y in ys]
        try:
            sol = solve_linear_system_frac(A, rhs)
        except Exception:
            continue
        # check all coeffs are integers and match non-negative (they were generated with getrandbits)
        ok = True
        for c in sol:
            if c.denominator != 1:
                ok = False
                break
            if c.numerator < 0:
                ok = False
                break
        if ok:
            valid.append(s)
    return valid, (residue, modulus)

if __name__ == "__main__":
    k, shares = parse_input()
    valid, congr = recover_secret(k, shares)
    print("CRT constraint (residue, modulus) =", congr)
    if not valid:
        print("No valid secret found in 0..999999 (maybe different secret bounds).")
    else:
        print("Recovered secret candidates (in 0..999999):")
        for s in valid:
            print(s)
