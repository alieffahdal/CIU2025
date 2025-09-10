#!/usr/bin/env python3
import socket, re

HOST = "202.10.42.145"
PORT = 10011
SECRET = 5725253323421492640956421009388656787125091433759995109216371510036114960960725226760948640328560441372314482617060228358538524581767026936615994171194484044945370843325249443396991649794873640919507493598531108726542991839450241055117351521

with socket.create_connection((HOST, PORT), timeout=10) as s:
    buf = b""
    s.settimeout(5)
    while True:
        try:
            chunk = s.recv(4096)
            if not chunk: break
            buf += chunk
            if b"What is the secret" in buf:
                break
        except socket.timeout:
            break

    print(buf.decode(errors="ignore"))
    s.sendall(str(SECRET).encode() + b"\n")

    out = b""
    s.settimeout(5)
    try:
        while True:
            data = s.recv(4096)
            if not data: break
            out += data
    except socket.timeout:
        pass

print("\n[Server output]")
print(out.decode(errors="ignore"))

m = re.search(r"(CIU\\{[^\\n}]*\\})", out.decode(errors="ignore"))
print("\nFLAG:", m.group(1) if m else "Not detected—check output above")
