#!/usr/bin/env python3
# solve_hastad.py
# Requirements: pycryptodome
# pip install pycryptodome

from Crypto.Util.number import long_to_bytes
from Cryptodome.Cipher import AES
import base64
import math


ciphertexts= 701912236838003059218240709609639695702845943525803864027728188778875846171591219905642645609400939168654021522182691863655497153473574271210210286787294044877813374481013687163804558024459462649422744728198916139028397500637178375, 701912236838003059218240709609639695702845943525803864027728188778875846171591219905642645609400939168654021522182691863655497153473574271210210286787294044877813374481013687163804558024459462649422744728198916139028397500637178375, 701912236838003059218240709609639695702845943525803864027728188778875846171591219905642645609400939168654021522182691863655497153473574271210210286787294044877813374481013687163804558024459462649422744728198916139028397500637178375
pub_keys= [(3, 86425533438192543078915925223778492057376911833773659541049545083461842994430949090959790410902240117592889245311230009889871649401874605165267306849866372592683190819306454914289828911998054019202711614017525955521685275181584424046712863463349754310201176488258705406245569225338276925301227099609441918227), 
              (3, 133539324056384270170786860294301833124695744581416861505503710009128908561235758846123429453349820021781394412347372726685425482828585135631482452685535416512894633259209230360369726490360446499233268290032246769566155223950114606228338061926430829486047206999573380471301245937467908785814148472859169963057), 
              (3, 87666324472809590045695324382283318087606704560372060453544166497754867058514996701765403730277195500117138250863429026560166339334025450229695402688310834451447319749758945635154711626784494606100913099300842601764748780282315585516465994052429305595138199842617849350513913168493970132937101796544310044991)]
enc_message = "lp93nMun3jKHRGUdfFIE0FMjnpq1syi7mlsuKyrzdLU/VULK8xGwrOscR1ukWQ7qaPSmDbJxxSQ9qZYRoeFBOw=="
iv_raw = b"5198150478125002"

# =========== INPUT: paste data dari encrypted.txt di sini ============
# Contoh format:
# ciphertexts = [12345, 67890, 13579]
# pub_keys = [(3, n1), (3, n2), (3, n3)]
# enc_message = "<base64 string>"   # Encrypted Message dari file
# iv_raw = b"..." or "..."          # isi Initialization Vector (yang tertulis di file)
# ====================================================================



# -------------- helper: modular inverse --------------
def egcd(a, b):
    if b == 0:
        return (1, 0, a)
    x, y, g = egcd(b, a % b)
    return (y, x - (a // b) * y, g)

def modinv(a, m):
    x, y, g = egcd(a, m)
    if g != 1:
        raise Exception("No modular inverse")
    return x % m

# -------------- CRT to combine c_i --------------
def crt_combine(cs, ns):
    assert len(cs) == len(ns)
    N = 1
    for n in ns:
        N *= n
    result = 0
    for c, n in zip(cs, ns):
        Ni = N // n
        inv = modinv(Ni, n)
        result = (result + c * Ni * inv) % N
    return result, N

# -------------- integer cube root (floor) --------------
def integer_nth_root(x, n):
    # binary search for floor(root)
    lo = 0
    hi = 1 << ((x.bit_length() // n) + 2)
    while lo < hi:
        mid = (lo + hi) // 2
        if mid**n < x:
            lo = mid + 1
        else:
            hi = mid
    return lo if lo**n == x else lo-1

# ----------------- run Hastad -----------------
cs = ciphertexts
ns = [n for (e, n) in pub_keys]
if not (len(cs) == len(ns) == 3):
    print("Perhatian: script ini diasumsikan 3 ciphertext + 3 modulus untuk e=3.")
C, N = crt_combine(cs, ns)
# C should equal m^3 (if m^3 < N)
m_cubert = integer_nth_root(C, 3)

if (m_cubert**3) != C:
    print("[!] Perhatian: m^3 != CRT(C). Mungkin m^3 >= N atau ada kesalahan input.")
else:
    print("[+] cube root succeeded. recovered integer aes_key:")
    aes_key_bytes = long_to_bytes(m_cubert)
    print(aes_key_bytes)
    # if aes_key_bytes shorter than expected (32 bytes) maybe leading zeros lost; try pad
    if len(aes_key_bytes) < 32:
        print("[i] aes_key kurang dari 32 byte, mencoba pad kiri dengan nulls")
        aes_key_bytes = aes_key_bytes.rjust(32, b'\x00')
        print("[i] padded key len:", len(aes_key_bytes))

    # -------------- AES decryption --------------
    try:
        # enc_message mungkin string "error encryption" jika server gagal; pastikan base64
        ct = base64.b64decode(enc_message)
    except Exception as ex:
        print("Error: Encrypted message bukan base64. Pastikan nilai 'enc_message' valid.")
        raise

    # IV handling:
    # file challenge menulis iv sebagai bytes(str(iv^key), 'utf-8') -> biasanya ASCII decimal string
    if isinstance(iv_raw, str):
        iv_bytes = iv_raw.encode()
    else:
        iv_bytes = iv_raw

    # AES-CBC membutuhkan IV 16 bytes. Jika panjang berbeda, coba pad/truncate:
    if len(iv_bytes) != 16:
        print(f"[!] IV length = {len(iv_bytes)} bytes, adjusting to 16 bytes (if safe).")
        # two options: truncate or right-pad with zeros. Pilih truncate if longer, pad-left if shorter
        if len(iv_bytes) > 16:
            iv_bytes = iv_bytes[:16]
        else:
            iv_bytes = iv_bytes.ljust(16, b'\x00')
        print("[i] adjusted IV length:", len(iv_bytes))

    cipher = AES.new(aes_key_bytes, AES.MODE_CBC, iv_bytes)
    pt = cipher.decrypt(ct)
    # try PKCS7 unpadding
    pad_len = pt[-1]
    if 1 <= pad_len <= 16 and pt.endswith(bytes([pad_len])*pad_len):
        pt = pt[:-pad_len]
    print("[+] plaintext (possible flag):")
    print(pt.decode(errors='ignore'))

    print("len(cs) =", len(cs))
print("len(ns) =", len(ns))

C, N = crt_combine(cs, ns)

