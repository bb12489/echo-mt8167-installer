.syntax unified
.arm
.section .text.entry,"ax"
.global _start
_start:
    b entry
    .org 0x24
    .word 0x016f2818
    .word 0
    .word 0 /* Full wrapped zImage end is filled by the image builder. */
    .org 0x40
entry:
    mov r4, r2
    ldr sp, =0x4e01fff0
    mov r0, r4
    bl patch_slot_cmdline
    cmp r0, #1
    bne failed
    ldr r5, [r4, #4]
    rev r5, r5
    add r5, r4, r5
    bic r3, r4, #31
clean:
    mcr p15, 0, r3, c7, c10, 1
    add r3, r3, #32
    cmp r3, r5
    blo clean
    dsb sy
    mov r0, #0
    mov r1, #0
    mov r2, r4
    ldr pc, =0x40009000
failed:
    ldr r0, =0x11005000
    mov r1, #0x58
    str r1, [r0]
halt:
    wfi
    b halt
