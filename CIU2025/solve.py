from Crypto.Util.number import long_to_bytes
from Crypto.Cipher import AES
import base64

# Data dari file output
c = 701912236838003059218240709609639695702845943525803864027728188778875846171591219905642645609400939168654021522182691863655497153473574271210210286787294044877813374481013687163804558024459462649422744728198916139028397500637178375
enc_message = "lp93nMun3jKHRGUdfFIE0FMjnpq1syi7mlsuKyrzdLU/VULK8xGwrOscR1ukWQ7qaPSmDbJxxSQ9qZYRoeFBOw=="
iv_raw = b'5198150478125002'

# Cube root (karena e=3)
def integer_cuberoot(x):
    lo, hi = 0, x
    while lo < hi:
        mid = (lo+hi)//2
        if mid**3 < x:
            lo = mid+1
        else:
            hi = mid
    return lo

m = integer_cuberoot(c)
aes_key = long_to_bytes(m)
print("[+] AES key:", aes_key, len(aes_key))

# Pastikan key 32 bytes (AES-256)
if len(aes_key) < 32:
    aes_key = aes_key.rjust(32, b'\x00')

# AES decryption
ct = base64.b64decode(enc_message)
iv_bytes = iv_raw
if len(iv_bytes) != 16:
    iv_bytes = iv_bytes[:16] if len(iv_bytes) > 16 else iv_bytes.ljust(16, b'\x00')

cipher = AES.new(aes_key, AES.MODE_CBC, iv_bytes)
pt = cipher.decrypt(ct)

# Unpad PKCS7
pad_len = pt[-1]
if 1 <= pad_len <= 16 and pt.endswith(bytes([pad_len])*pad_len):
    pt = pt[:-pad_len]

print("[+] Plaintext:", pt.decode(errors="ignore"))
