from Crypto.Cipher import AES
from Crypto.Util.Padding import unpad

# Kunci yang Anda temukan dari SageMathCell
key_hex = "329cd270e65a724af2a0747036f29e64"

# ==========================================================
# GANTI NILAI DI BAWAH INI DENGAN OUTPUT DARI SERVER
# ==========================================================
iv_hex = "ba0f0db108b86d80a0cc508649237a1d"
ciphertext_hex = "ed3b7233827e9d80b93800edea742e3b58a9ece0e48c6ef16decb09b10eb4565330579c6a9244f1a9444ed307034637962d6a7084c4a44022ae60d1ebfc238622d137e4f2a1c017303ec223fd8578a14"
# ==========================================================

# Konversi dari hex ke bytes
key = bytes.fromhex(key_hex)
iv = bytes.fromhex(iv_hex)
ciphertext = bytes.fromhex(ciphertext_hex)

# Buat objek cipher dan dekripsi
cipher = AES.new(key, AES.MODE_CBC, iv)
decrypted_padded_flag = cipher.decrypt(ciphertext)

# Hapus padding untuk mendapatkan flag asli
flag = unpad(decrypted_padded_flag, AES.block_size)

print("[*] Proses dekripsi selesai!")
print(f"\n[!] FLAG: {flag.decode()}")