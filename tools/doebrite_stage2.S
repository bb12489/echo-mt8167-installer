/*
 * Doebrite Chain-B boot-tail loader - project source, no vendor payload.
 *
 * Reads the embedded [kernel+dtb][ramdisk] payload from boot_a or boot_b
 * into the LK staging buffer (0x45000000), updates the parsed boot header
 * fields and ramdisk pointers consumed by the stock LK boot tail, and
 * returns 1 so LK hands off cleanly to Linux.
 */
.syntax unified
.thumb

    push {r4, lr}
    sub  sp, #8
    ldr  r0, =0x45000000
    str  r0, [sp]
    ldr  r0, =__PAY_LEN__
    str  r0, [sp, #4]
    ldr  r0, =0x41D6E498
    movs r1, #0
    ldr  r2, =0x00100000
    movs r3, #0
    bl   #0x41E19B8C
    add  sp, #8
    cmp  r0, #0
    blt  err

    ldr  r2, =0x41E38E28
    ldr  r2, [r2]
    ldr  r2, [r2]
    ldr  r0, =__KLEN__
    str  r0, [r2, #8]
    ldr  r0, =__RAM_LEN__
    str  r0, [r2, #0x10]

    ldr  r2, =0x41E38F00
    ldr  r2, [r2]
    ldr  r0, =__RAM_LEN__
    str  r0, [r2]

    ldr  r2, =0x41E38E24
    ldr  r2, [r2]
    ldr  r0, =__STG_RAMDISK__
    str  r0, [r2]

    ldr  r0, =msg_ok
    bl   #0x41E1FE0C
    movs r0, #1
    pop  {r4, pc}

err:
    mov  r1, r0
    ldr  r0, =msg_err
    bl   #0x41E1FE0C
    movs r0, #0
    pop  {r4, pc}

msg_ok:
    .asciz "M3OK\r\n"
msg_err:
    .asciz "M3E%d\r\n"
