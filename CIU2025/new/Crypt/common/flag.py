from Crypto.Cipher import AES
from Crypto.Util.Padding import unpad

key = bytes.fromhex("e030ebf1df1e32577ee50239cb6a1663")
iv = bytes.fromhex("e6b66caa57cdbb540ebbffd75833b660")
ct = bytes.fromhex("07f170f47fe56bcbc6090440f49fcd9717f1e73615292cda6438a248c6e0b45fa2157b5fe57057b31ad077f71ab06aa348f816ebcc4b438f67147bd96a69fcfb1a8fa397c6668d15ac3be590382b7467")

cipher = AES.new(key, AES.MODE_CBC, iv)
pt_raw = cipher.decrypt(ct)

# Coba print hasil dekripsi sebelum unpad
print("Plaintext (raw):", pt_raw.hex())

try:
    pt = unpad(pt_raw, AES.block_size)
    print("Plaintext (decoded):", pt.decode())
except ValueError as e:
    print("Gagal unpad:", e)
