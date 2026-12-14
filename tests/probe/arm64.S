// Linux ELF entry point. Deliver sockaddr_in to 10.88.0.3:9090 via TCP and UDP.
    mov x20, #1
1:  mov x0, #2
    mov x1, x20
    mov x2, #0
    mov x8, #198
    svc #0
    mov x19, x0
    adr x1, 2f
    mov x2, #16
    mov x8, #203
    svc #0
    mov x0, x19
    adr x1, 2f
    mov x2, #8
    mov x8, #64
    svc #0
    add x20, x20, #1
    cmp x20, #3
    b.ne 1b
    mov x0, #37
    mov x8, #93
    svc #0
2:  .byte 2,0,35,130,10,88,0,3
    .quad 0
