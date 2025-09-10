cs_int = ...  # dari output menu 2
L = (cs_int.bit_length() + 7) // 8  # panjang bytes ciphertext secret
cs = cs_int.to_bytes(L, 'big')
