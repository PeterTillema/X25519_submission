INCLUDE "linker_script.ld"

/* Standalone layout: assemble x25519.s with X25519_STANDALONE = 1 (see Makefile)
 * so its scratch is the loadable .x25519.data section placed here. Host projects
 * build with X25519_STANDALONE = 0 and must place .crypto_scratch.x25519 and
 * .x25519.reloc themselves, with equivalent ASSERTs. */
SECTIONS
{
    .x25519_data :
    {
        . = ALIGN(0x100) + 0xC0;
        KEEP(*(.x25519.data))
        KEEP(*(.x25519.data.*))
        _x25519_data_end = .;
    } >prgm

    .x25519_reloc 0xE30800 : AT(_x25519_data_end)
    {
        _x25519_reloc_run_start = .;
        KEEP(*(.x25519.reloc))
        KEEP(*(.x25519.reloc.*))
        _x25519_reloc_run_end = .;
    } >prgm

    _x25519_reloc_load_start = LOADADDR(.x25519_reloc);
    _x25519_reloc_len = SIZEOF(.x25519_reloc);

    /* Layout invariants the code in x25519.s depends on. */
    ASSERT(SIZEOF(.x25519_reloc) <= 1020,
           "Error: .x25519_reloc exceeds the documented 1020-byte cursorImage")
    ASSERT(ADDR(.x25519_reloc) == 0xE30800,
           "Error: .x25519_reloc is not at the cursorImage base")
    ASSERT(_x25519_reloc_run_end <= 0xE30BFC,
           "Error: .x25519_reloc runs past the documented cursorImage end")
    ASSERT((_x25519_product_end & 0xFF) == 0,
           "Error: X25519 _product does not end on a 256-byte boundary")
    ASSERT(_x25519_product_end - 64 >= _x25519_reloc_run_start && _x25519_product_end <= _x25519_reloc_run_end,
           "Error: X25519 _product is not inside .x25519_reloc")
    /* _a.._f are the last 0xC0 bytes of the 256-byte scratch and are addressed
     * by their low byte only, so they must share one 256-byte page. The first
     * check proves the scratch really is the end of this section (it is an
     * orphan placed elsewhere if x25519.s was assembled without
     * X25519_STANDALONE = 1). */
    ASSERT(_x25519_scratch_end == _x25519_data_end,
           "Error: X25519 scratch is not in .x25519_data (assembled without X25519_STANDALONE=1?)")
    ASSERT((_x25519_data_end & 0xFF) == 0xC0,
           "Error: X25519 scratch _a.._f do not share one 256-byte page")
}
INSERT AFTER .data;
