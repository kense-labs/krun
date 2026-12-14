// Linux ELF entry point. Deliver sockaddr_in to 10.88.0.3:9090 via TCP and UDP.
    mov $1,%r12d
1:  mov $2,%edi
    mov %r12d,%esi
    xor %edx,%edx
    mov $41,%eax
    syscall
    mov %eax,%edi
    lea 2f(%rip),%rsi
    mov $16,%edx
    mov $42,%eax
    syscall
    mov $8,%edx
    mov $1,%eax
    syscall
    inc %r12d
    cmp $3,%r12d
    jne 1b
    mov $37,%edi
    mov $60,%eax
    syscall
2:  .byte 2,0,35,130,10,88,0,3
    .quad 0
