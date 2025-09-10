#!/usr/bin/env python3
from pwn import *
from Crypto.Util.number import *

if not args.LOCAL:
    with open("nc.sh") as f:
        NC = f.read().strip().split()
        f.close()
    SRVR = NC[1]
    PORT = NC[2]
    r = remote(SRVR, PORT, level="warning")
else:
    r = process("./chall.py", level="debug")


def main():
    r.sendlineafter(b"> ", b"2")
    r.recvuntil(b"ciphertext = ")
    ct0 = int(r.recvline(0).decode())
    r.sendlineafter(b"> ", b"1")
    r.sendlineafter(b"plaintext = ", str(ct0).encode())
    r.recvuntil(b"ciphertext = ")
    ct1 = int(r.recvline(0).decode())
    secret = str(bytes_to_long(long_to_bytes(ct1)[:128])).encode()
    r.sendlineafter(b"> ", b"3")
    r.sendlineafter(b"secret: ", secret)
    print(r.recv().decode())
    return 0


if __name__ == "__main__":
    main()