ENTRY(_start)
SECTIONS {
    . = 0x40008000;
    .text : { *(.text.entry) *(.text*) *(.rodata*) }
    /DISCARD/ : { *(.ARM.exidx*) *(.ARM.extab*) *(.comment*) *(.note*) }
}
