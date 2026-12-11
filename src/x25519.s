.equ INT_SIZE, 32
.equ P_OFFSET, 19

; Code size: 3580 bytes
; Relocation size: 953 bytes of the 1020-byte cursorImage (802 code copied per call as 617 + 185 around 19 padding and
; 132 window data, whose _product ends at 0xE30B00)
; Data size: 256 bytes (+ padding)
; Read only data size: 32 bytes

; Build configuration
;   X25519_STANDALONE = 1 (the Makefile here passes --defsym X25519_STANDALONE=1): the scratch below is the loadable
;     .x25519.data section, placed by relocate.ld. Use this for the demo/test program in this repository.
;   X25519_STANDALONE = 0 (the default): the scratch is the uninitialised .crypto_scratch.x25519 section, which a host
;     linker script places (lwIP-CE overlays it with the other primitives' scratch).
; Both layouts need .x25519.reloc at ti.cursorImage, and the scratch as the last 0x100 bytes of its output section,
; starting at ALIGN(0x100) + 0xC0 so that _a.._f (addressed by low byte only) share one 256-byte page. relocate.ld
; lists the ASSERTs a host linker script must repeat (on _x25519_product_end and _x25519_scratch_end).
.ifndef X25519_STANDALONE
.equ X25519_STANDALONE, 0
.endif

    .assume adl=1

.equ ti.cursorImage, 0E30800h

    .global _tls_x25519_secret
    .type   _tls_x25519_secret, @function
    .global _tls_x25519_publickey
    .type   _tls_x25519_publickey, @function
    .global _x25519_product_end         ; linker script layout ASSERTs only (not part of the API)
    .global _x25519_scratch_end         ; linker script layout ASSERTs only (not part of the API)

    .section .text

.equ arg1, 3
.equ arg2, 6
.equ sparg1, 6
.equ sparg2, 9
.equ sparg3, 12

_tls_x25519_publickey:
; Inputs:
;   arg1 = public_key
;   arg2 = private_key
; Same as _tls_x25519_secret with u = 9, except that the ladder computes x1 * z3 as 9 z3 with _x25519_mul9. The choice
; depends only on which API entry point was called (public), never on the peer pointer or value.
    ld      iy, 0
    add     iy, sp
    ld      hl, _9
    push    hl
    ld      hl, (iy + arg2)
    push    hl
    ld      hl, (iy + arg1)
    push    hl
    ld      iy, _x25519_mul9    ; ladder x1 multiply: x1 = 9
    call    _x25519_secretEntry
.rept 3
    pop     hl
.endr
    ret

_tls_x25519_secret:
; Inputs:
;   arg1 = shared_secret (out)
;   arg2 = my_private (scalar)
;   arg3 = their_public (point)
; Timing first attempt: 482,792,828 cc
; Timing current:       122,686,842 cc     ; CEbox; publickey 111,080,551 cc
tempVariables:
.equ tempVariables.mainLoopIndex, 0                   ; Main loop index
.equ tempVariables.prevMask, 0                        ; Ladder: previous bit mask (shares the byte; ends as m_3, then overwritten)

.equ tempVariables.size, 4

    ld      iy, _BigIntMul      ; ladder x1 multiply: generic x1 = u (also when u = 9)
_x25519_secretEntry:
; IY = ladder x1 multiply routine (public: set by the API entry point), patched into the _x25519_x1Mul jp slot below
    push    ix
    ld      ix, -tempVariables.size
    add     ix, sp
    ld      sp, ix
; Relocate code to be more performant: two code blocks around the window data area, which needs no copy
    ld      hl, _x25519_reloc_load_start
    ld      de, _x25519_reloc_run_start
    ld      bc, _x25519_reloc_code_a_end - _x25519_reloc_run_start
    ldir
    ld      bc, _x25519_reloc_code_b_start - _x25519_reloc_code_a_end
    add     hl, bc              ; hl -> load image of code block B
    ld      de, _x25519_reloc_code_b_start
    ld      bc, _x25519_reloc_code_end - _x25519_reloc_code_b_start
    ldir
    ld      (_x25519_x1Mul + 1), iy ; RAM jp slot target (the installer does not relocate inside the load image)
; Copy point to actual point and edit byte 31
    ld      de, _point
    ld      hl, (ix + sparg3 + tempVariables.size)
    ld      c, INT_SIZE - 1
    ldir
    ld      a, (hl)
    and     a, 0x7F
    ld      (de), a
; Reduce _point mod p (RFC 7748 §5): values in [p, 2^255-1] must be reduced.
; Subtract p from _point into _product, then constant-time select the reduced
; value back into _point iff _point >= p. _product is dead scratch here (the
; first square reinitialises it, and it is wiped on exit), so a one-way
; select is sufficient; no swap needed.
; Invariant on exit: BCU = B = 0 and C = select mask. The scalar-clamp and first-step
; ldir's below rely on BC[23:8] being zero, as left by the preceding ldir's.
    ld      hl, _point
    ld      de, _product
    ld      a, (hl)
    sub     a, -P_OFFSET        ; a = _point[0] - (-19) = _point[0] + 19 (sub p byte 0 = ED)
    ld      (de), a
    ld      b, INT_SIZE - 2
    ld      c, -1
.reducePointLoop:
    inc     de
    inc     hl
    ld      a, (hl)
    sbc     a, c                ; subtract 0xFF with borrow
    ld      (de), a
    djnz    .reducePointLoop
    inc     de
    inc     hl
    ld      a, (hl)
    sbc     a, 0x7F             ; subtract 0x7F with borrow (high byte of p LE)
    ld      (de), a
    ccf                         ; CF was set iff _point < p; flip: CF set iff _point >= p
    sbc     a, a                ; a = _point >= p ? 0xFF : 0x00
    ld      c, a                ; c = select mask
    ld      b, INT_SIZE         ; hl = _point + 31, de = _product + 31; walk down
.reducePointSelect:
    ld      a, (de)             ; _point[i] ^= mask & (_point[i] ^ _product[i])
    xor     a, (hl)
    and     a, c
    xor     a, (hl)
    ld      (hl), a
    dec     hl
    dec     de
    djnz    .reducePointSelect  ; exits with B = 0, BCU untouched (= 0)
    ld      de, _clamped
; Copy scalar to clamped, and edit byte 0 and byte 31
    ld      hl, (ix + sparg2 + tempVariables.size)
    ld      a, (hl)
    and     a, 0xF8
    ld      (de), a
    inc     hl
    inc     de
    ld      c, INT_SIZE - 2
    ldir
    ld      a, (hl)
    add     a, a            ; Bits 255 (unused) and 254 (set by clamping, done by the closed-form step below) are
    add     a, a            ; shifted out
    ld      (de), a
; First ladder step in closed form (bit 254 = 1 for every clamped scalar, so this is public). From (1:0, u:1) the
; generic step gives x2 = 4u^2, z2 = 4u, x3 = (u^2 - 1)^2, z3 = 4u ((u + 1)^2 + a24 4u), left unswapped.
    ld      hl, $FF0000
    ld      de, _f
    ld      c, INT_SIZE
    ldir                    ; _f = 0
    ld      a, 1
    ld      (_f), a         ; _f = 1
    ld      de, _e
    ld      hl, _point
    call    _BigIntSqr      ; _e = s = u^2, BC = 0, cf = reset
    ld      de, _a
    ld      hl, _e
    ld      c, INT_SIZE
    ldir
    ld      de, _a
    ld      hl, _e
    call    _BigIntAdd      ; _a = 2s
    ld      de, _a
    ld      hl, _a
    call    _BigIntAdd      ; _a = x2 = 4s
    ld      de, _b
    ld      hl, _e
    ld      c, INT_SIZE
    ldir
    ld      de, _b
    ld      hl, _f
    call    _BigIntSub      ; _b = s - 1
    ld      de, _b
    ld      hl, _b
    call    _BigIntSqr      ; _b = x3 = (s - 1)^2
    ld      de, _c
    ld      hl, _point
    ld      c, INT_SIZE
    ldir
    ld      de, _c
    ld      hl, _point
    call    _BigIntAdd      ; _c = 2u
    ld      de, _e
    ld      hl, _c
    call    _BigIntAdd      ; _e = s + 2u
    ld      de, _e
    ld      hl, _f
    call    _BigIntAdd      ; _e = AA = (u + 1)^2
    ld      de, _c
    ld      hl, _c
    call    _BigIntAdd      ; _c = z2 = 4u
    ld      de, _d
    ld      hl, _c
    call    _x25519_mul121665   ; _d = a24 4u
    ld      de, _d
    ld      hl, _e
    call    _BigIntAdd      ; _d = AA + a24 4u
    ld      de, _d
    ld      iy, _d
    ld      hl, _c
    call    _BigIntMul      ; _d = z3, BC = 0
    ld      hl, _clamped + INT_SIZE - 1
    ld      (ix + tempVariables.prevMask), b    ; prev mask = 0 (B = 0, state unswapped)
    ld      b, 254          ; b = loop index
    ld      c, 1 << 5       ; c = bit mask
    call    mainCalculationLoop

; Reject an all-zero shared secret (RFC 7748 §6.1. RFC 7748)
    ld      hl, (ix + sparg1 + tempVariables.size)
    ld      b, INT_SIZE
    xor     a, a
.checkNonzero:
    or      a, (hl)
    inc     hl
    djnz    .checkNonzero

    neg
    sbc     a, a
    and     a, 1

    ; Wipe the complete writable X25519 scratch arena, including the clamped
    ; private scalar and ladder state, then the window data area (operand
    ; copies, carry cell, pre-normalisation product). Preserve the boolean
    ; return value across the erase.
    push    af
    ld      hl, $FF0000
    ld      de, _point
    ld      bc, _x25519_scratch_end - _point
    ldir
    ld      hl, $FF0000
    ld      de, _x25519_win_data
    ld      bc, X25519_WIN_DATA_SIZE
    ldir
    pop     af
    
    lea     hl, ix + tempVariables.size
    ld      sp, hl
    pop     ix
    ret

mainCalculationLoop:
; B loops back from 254 to 4 (bits 253..3)
    push    bc

    ; Get bit; RFC 7748 merged cswap: swap mask = m_t ^ m_prev, one swap per step
    rlc     (hl)         ; hl -> clamped pointer
    push    hl
    sbc     a, a            ; a = m_t
    ld      c, a
    xor     a, (ix + tempVariables.prevMask)
    ld      (ix + tempVariables.prevMask), c
    ld      c, a
; swap _a, _b
    ld      de, _a
    ld      hl, _b
    ld      iyh, INT_SIZE / 2 * 2
    call    _BigIntSwap
; fadd _e, _a, _c
    ex      de, hl              ; de -> _e
    ld      l, _a & 0xFF
    ld      bc, INT_SIZE
    ldir
    ld      e, _e & 0xFF      ; hl -> _c
    call    _BigIntAdd
; fsub _a, _a, _c
    ld      e, _a & 0xFF
    ld      l, _c & 0xFF
    call    _BigIntSub
; fadd _c, _b, _d
    ld      l, _b & 0xFF      ; de -> _c
    ld      c, INT_SIZE
    ldir
    ld      e, _c & 0xFF      ; hl -> _d
    call    _BigIntAdd
; fsub _b, _b, _d
    ld      l, _d & 0xFF      ; de -> _b
    call    _BigIntSub
; fsquare _d, _e
    ld      l, _e & 0xFF        ; de -> _d
    call    _BigIntSqr
; fsquare _f, _a
    ld      de, _f            ; full load: DE = INT_SIZE - 2 (30) after mul/sqr
    ld      l, _a & 0xFF
    call    _BigIntSqr
; fmul _a, _c, _a
    ld      iy, _c
    ld      de, _a
    ld      l, e
    call    _BigIntMul
; fmul _c, _b, _e
    ld      iy, _b
    ld      de, _c
    ld      l, _e & 0xFF
    call    _BigIntMul
; fadd _e, _a, _c
    ld      de, _e
    ld      l, _a & 0xFF
    ld      c, INT_SIZE
    ldir
    ld      e, _e & 0xFF      ; hl -> _c
    call    _BigIntAdd
; fsub _a, _a, _c
    ld      e, _a & 0xFF
    ld      l, _c & 0xFF
    call    _BigIntSub
; fsquare _b, _a
    ld      l, _a & 0xFF
    ld      e, _b & 0xFF
    call    _BigIntSqr
; copy _d, _c
    ld      de, _c
    inc     hl                  ; hl -> _d
    ld      c, INT_SIZE
    ldir
; fsub _c, _c, _f
    ld      e, _c & 0xFF
    ld      l, _f & 0xFF
    call    _BigIntSub
; fmul _a, _c, 121665
    ld      de, _a
    ld      hl, _c
    call    _x25519_mul121665
; fadd _a, _a, _d
    ld      de, _a
    ld      hl, _d
    call    _BigIntAdd
; fmul _c, _c, _a
    ld      iy, _c              ; de -> _c
    ld      l, _a & 0xFF
    call    _BigIntMul
; fmul _a, _d, _f
    ld      iy, _d
    ld      de, _a
    ld      l, _f & 0xFF
    call    _BigIntMul
; fmul _d, _b, _point through the entry-selected slot: _BigIntMul, or _x25519_mul9 (ignores HL) for publickey
    ld      iy, _b
    ld      de, _d
    ld      hl, _point
    call    _x25519_x1Mul
; fsquare _b, _e
    ld      de, _b
    ld      l, _e & 0xFF
    call    _BigIntSqr

; Get to the next bit (no swap back; the state stays swapped by m_t)
    pop     de              ; de -> clamped pointer
    pop     bc              ; b -> loop index, c -> mask
    rrc     c               ; loop through the bit mask
    sbc     hl, hl
    add     hl, de          ; hl -> clamped pointer, decremented if the carry flag was set
    dec     b
    ld      a, b
    cp      a, 3
    jp      nz, mainCalculationLoop

; Clamping makes bits 2..0 zero (public), so the last 3 steps only double (x2, z2). Undo the m_3 swap, then double
; with the ladder's own formulas. Ends with _a = x2, _c = z2 as the inversion expects.
    ld      c, (ix + tempVariables.prevMask)    ; c -> m_3
    ld      de, _a
    ld      hl, _b
    ld      iyh, INT_SIZE / 2 * 2
    call    _BigIntSwap         ; cf = reset
    ld      (ix + tempVariables.mainLoopIndex), 3   ; overwrites m_3
.doubleLoop:
; fadd _e, _a, _c
    ld      de, _e
    ld      hl, _a
    ld      bc, INT_SIZE
    ldir
    ld      de, _e
    ld      hl, _c
    call    _BigIntAdd          ; _e = A
; fsub _a, _a, _c
    ld      de, _a
    ld      hl, _c
    call    _BigIntSub          ; _a = B
; fsquare _d, _e
    ld      de, _d
    ld      hl, _e
    call    _BigIntSqr          ; _d = AA
; fsquare _f, _a
    ld      de, _f
    ld      hl, _a
    call    _BigIntSqr          ; _f = BB
; fmul _a, _d, _f
    ld      de, _a
    ld      iy, _d
    ld      hl, _f
    call    _BigIntMul          ; _a = x2 = AA * BB
; fsub _c, _d, _f
    ld      de, _c
    ld      hl, _d
    ld      bc, INT_SIZE
    ldir
    ld      de, _c
    ld      hl, _f
    call    _BigIntSub          ; _c = E = AA - BB
; fmul _b, _c, 121665
    ld      de, _b
    ld      hl, _c
    call    _x25519_mul121665
; fadd _b, _b, _d
    ld      de, _b
    ld      hl, _d
    call    _BigIntAdd          ; _b = AA + a24 * E
; fmul _c, _c, _b
    ld      de, _c
    ld      iy, _c
    ld      hl, _b
    call    _BigIntMul          ; _c = z2 = E * (AA + a24 * E), cf = reset
    dec     (ix + tempVariables.mainLoopIndex)  ; keeps cf
    jp      nz, .doubleLoop

; Inverse _c: _c = _c^(p-2) with the ref10 addition chain (254S + 11M). Only _a (x2) and _c (z2) are live after the
; ladder, so _b, _d, _e, _f are temporaries. Every count and address is a public constant.
    ld      bc, 0
    ld      de, _b
    ld      hl, _c
    ld      a, 1
    call    _x25519_sqrN        ; _b = z^2
    ld      hl, _x25519_invChain
.invStep:
    push    hl
    ld      de, _a
    ld      e, (hl)             ; de -> sqdst
    inc     hl
    ld      a, (hl)             ; a -> n
    inc     hl
    ld      c, (hl)
    ld      hl, _a
    ld      l, c                ; hl -> src
    or      a, a
    call    nz, _x25519_sqrN    ; sqdst = src^(2^n)
    pop     hl
    ld      iy, _a
    ld      a, (hl)
    ld      iyl, a              ; iy -> sqdst
    inc     hl
    inc     hl
    inc     hl
    ld      c, (hl)
    inc     hl
    ld      de, _a
    ld      e, (hl)             ; de -> muldst
    inc     hl
    push    hl
    ld      hl, _a
    ld      l, c                ; hl -> mulsrc
    call    _BigIntMul          ; muldst = sqdst * mulsrc
    pop     hl
    ld      a, (hl)
    inc     a
    jr      nz, .invStep

; Final multiplication, putting the result in out
; fmul (ix + sparg1 + tempVariables.size), _a, _c
    ld      de, (ix + sparg1 + tempVariables.size)
    ld      iy, _a
    ld      hl, _c
    call    _BigIntMul
; Out is now in the range [0, 2^256), which is slightly more than 2p. Subtract p and swap if necessary. Repeat this step
; to account for the possible output in the range of [2p, 2^256).
    call    .normalizeModP
.normalizeModP:
    ld      hl, (ix + sparg1 + tempVariables.size)
; Perform the pack to calculate mod p instead of mod 2p
    ld      de, _product
; Subtract p from out and store to _product
    ld      a, (hl)
    sub     a, -P_OFFSET
    ld      (de), a
    ld      b, INT_SIZE - 2
    ld      c, -1
.subtractLoop:
; TODO: you can decide to unroll this loop a few times to have a small speed increase. However, that will only save ~800cc, while you add 150 bytes.
    inc     de
    inc     hl
    ld      a, (hl)
    sbc     a, c
    ld      (de), a
    djnz    .subtractLoop
    inc     de              ; Same as within the loop, but now 7F to not subtract the last bit
    inc     hl
    ld      a, (hl)
    sbc     a, 0x7F
    ld      (de), a
    ccf                     ; If the carry flag WAS set, out < p, so no swap needed. Flip the carry flag and call the swap
    sbc     a, a
    ld      bc, -INT_SIZE + 1
    add     hl, bc
    ex      de, hl
    add     hl, bc
    ld      c, a
    ld      iyh, INT_SIZE / 2
    jp      _BigIntSwap

_x25519_sqrN:
; dst = src^(2^n): one squaring src -> dst, then n - 1 in place (safe: _BigIntSqr writes out only at the end).
; Inputs:  A = n (1..255, public), DE = dst, HL = src (BC need not be 0: _BigIntSqr loads it)
; Outputs: BC = 0
    ld      (ix + tempVariables.mainLoopIndex), a
.sqrNLoop:
    push    de
    call    _BigIntSqr
    pop     hl
    push    hl
    pop     de
    dec     (ix + tempVariables.mainLoopIndex)
    jr      nz, .sqrNLoop
    ret

_x25519_invChain:
; Steps of the p-2 chain after _b = z^2: {sqdst, n, src, mulsrc, muldst}, meaning sqdst = src^(2^n) (skipped if n = 0),
; then muldst = sqdst * mulsrc. Low address bytes only: _a.._f share one 256-byte page (scratch is ALIGN(0x100)+0xC0).
    .db     _d & 0xFF,   2, _b & 0xFF, _c & 0xFF, _d & 0xFF ; _d = z^9
    .db     _d & 0xFF,   0, 0,         _b & 0xFF, _b & 0xFF ; _b = z^11
    .db     _e & 0xFF,   1, _b & 0xFF, _d & 0xFF, _d & 0xFF ; _d = z^(2^5-1)
    .db     _e & 0xFF,   5, _d & 0xFF, _d & 0xFF, _d & 0xFF ; _d = z^(2^10-1)
    .db     _e & 0xFF,  10, _d & 0xFF, _d & 0xFF, _e & 0xFF ; _e = z^(2^20-1)
    .db     _f & 0xFF,  20, _e & 0xFF, _e & 0xFF, _f & 0xFF ; _f = z^(2^40-1)
    .db     _f & 0xFF,  10, _f & 0xFF, _d & 0xFF, _d & 0xFF ; _d = z^(2^50-1)
    .db     _e & 0xFF,  50, _d & 0xFF, _d & 0xFF, _e & 0xFF ; _e = z^(2^100-1)
    .db     _f & 0xFF, 100, _e & 0xFF, _e & 0xFF, _f & 0xFF ; _f = z^(2^200-1)
    .db     _f & 0xFF,  50, _f & 0xFF, _d & 0xFF, _f & 0xFF ; _f = z^(2^250-1)
    .db     _f & 0xFF,   5, _f & 0xFF, _b & 0xFF, _c & 0xFF ; _c = z^(2^255-21)
    .db     0xFF                                            ; end

; out = x * K for a public constant K = k0 + 256 k1 + 65536 k2 with 38 K < 2^23, by product scanning. The result is in
; [0, 2^256) and congruent to x * K mod p. Fixed loop counts and addresses; secret bytes only reach mlt/add/adc/ld.
; Scratch (dead window data area, wiped on exit): pad[0..35] = 0, 0, x[0..31], 0, 0 and u[0..36], u zeroed.
; Column j (0..33): HL += pad[j+2] k0 + pad[j+1] k1 + pad[j] k2 (< 2^17), u[j..j+2] = HL, HL = u[j+1..j+3] (= HL >> 8,
; as u[j+3] is still 0). Then hi = u[32..34] < K, and u[0..31] += 38 hi with one more branch-free +38 if that wraps (the
; wrapped value is < 38 * 2^17 < 2^23, so the +38 on bytes 0..2 cannot carry). out may alias x (x is copied first).
; Inputs:  DE = out, HL = x
; Outputs: BC = 0, cf = reset, DE = out + INT_SIZE, HL = ?, IY = ?
.set _x25519_ms_pad, _x25519_win_data + 1
.equ X25519_MS_U, 36             ; u = pad + 36

.macro X25519_MULSMALL_TERM k, src, d
.if \k == 1
    ld      e, (iy + \d)
    ld      d, 0                ; DEU = 0 (pre-loop clear / mlt)
    add     hl, de
.elseif \k != 0
    ld      d, (iy + \d)
    ld      e, \src
    mlt     de                  ; DEU = 0
    add     hl, de
.endif
.endm

.macro X25519_MULSMALL k0, k1, k2
.if ((\k0) + ((\k1) << 8) + ((\k2) << 16)) * 38 >= (1 << 23)
    .error "X25519_MULSMALL: constant too large for the single-fold bound"
.endif
    push    de                  ; out
    ld      de, _x25519_ms_pad + 2
    ld      bc, INT_SIZE
    ldir                        ; pad[2..33] = x, BC = 0
    ld      (_x25519_ms_pad - 1), bc ; pad[0..1] = 0
    ex      de, hl
    ld      (hl), c
    push    hl
    pop     de
    inc     de
    ld      c, 2 + 37 - 1
    ldir                        ; pad[34..35] = u[0..36] = 0, BC = 0
    push    bc
    pop     hl                  ; HL = 0
    push    bc
    pop     de                  ; DEU = 0
    ld      iy, _x25519_ms_pad
    ld      c, \k0
    ld      a, \k1
    ld      b, INT_SIZE + 2
1:
    X25519_MULSMALL_TERM \k0, c, 2
    X25519_MULSMALL_TERM \k1, a, 1
    X25519_MULSMALL_TERM \k2, \k2, 0
    ld      (iy + X25519_MS_U), hl  ; u[j..j+2] = HL
    ld      hl, (iy + X25519_MS_U + 1) ; HL >>= 8
    inc     iy
    djnz    1b
    ; iy -> pad + 34, so u[i] = (iy + 2 + i)
    ld      hl, (iy + 2 + 32)   ; hl -> hi = u[32..34] < K
    add     hl, hl
    push    hl
    add     hl, hl
    push    hl
    add     hl, hl
    add     hl, hl
    add     hl, hl
    pop     de
    add     hl, de
    pop     de
    add     hl, de              ; hl -> 38 hi < 2^23
    ld      de, (iy + 2)
    add     hl, de
    ld      (iy + 2), hl        ; u[0..2] += 38 hi
    ld      c, b                ; BC = 0
.irp i, 3,6,9,12,15,18,21,24,27
    ld      hl, (iy + 2 + \i)
    adc     hl, bc
    ld      (iy + 2 + \i), hl
.endr
.irp i, 30,31
    ld      a, (iy + 2 + \i)
    adc     a, c
    ld      (iy + 2 + \i), a
.endr
    sbc     a, a
    and     a, 2 * P_OFFSET     ; a -> cf ? 38 : 0
    ld      hl, (iy + 2)
    ld      c, a
    add     hl, bc              ; < 2^24: cannot carry, so cf = reset
    ld      (iy + 2), hl
    lea     hl, iy + 2          ; hl -> u
    pop     de                  ; de -> out
    ld      c, INT_SIZE
    ldir
    ret
.endm

_x25519_mul121665:
; a24 = 121665 = 0x01DB41
    X25519_MULSMALL 0x41, 0xDB, 0x01

_x25519_mul9:
; out = 9 x, the publickey ladder's x1 * z3 (x1 = 9; reached only through the _x25519_x1Mul slot, see
; _tls_x25519_publickey). 9 x = L + 2^256 hi with hi <= 8 and 2^256 = 38 (mod p), so out = L + 38 hi in [0, 2^256), with
; one more branch-free +38 if that wraps (the wrapped value is < 38 * 8, so the +38 on bytes 0..1 cannot carry). Fixed
; loop counts and addresses; x bytes only reach mlt/add/adc/ld. out may alias x.
; Inputs:  DE = out, IY = x (HL is ignored: same register contract as the slot's _BigIntMul call)
; Outputs: BC = 0, cf = reset, DE = ?, HL = out + 1, IY = ?
    lea     hl, iy + 0
    push    de
    ld      iyl, INT_SIZE / 4
    xor     a, a                ; a -> carry byte
.mul9Loop:
.rept 4
    ld      c, (hl)
    ld      b, 9
    mlt     bc                  ; bc -> 9 x[j], b <= 8
    add     a, c
    ld      (de), a
    ld      a, b
    adc     a, 0                ; a -> next carry byte, <= 9
    inc     hl
    inc     de
.endr
    dec     iyl
    jr      nz, .mul9Loop
    pop     hl                  ; hl -> out
    ld      c, a
    ld      b, 2 * P_OFFSET
    mlt     bc                  ; bc -> 38 hi, b <= 1
    ld      a, (hl)
    add     a, c
    ld      (hl), a
    inc     hl
    ld      a, (hl)
    adc     a, b
    ld      (hl), a
    ld      bc, (INT_SIZE - 2) << 8 ; BCU = 0, B = 30, C = 0
.mul9Ripple:
    inc     hl
    ld      a, (hl)
    adc     a, c
    ld      (hl), a
    djnz    .mul9Ripple
    sbc     a, a
    and     a, 2 * P_OFFSET     ; a -> cf ? 38 : 0
    ld      de, -(INT_SIZE - 1)
    add     hl, de              ; hl -> out
    add     a, (hl)
    ld      (hl), a
    inc     hl
    ld      a, (hl)
    adc     a, c
    ld      (hl), a             ; cannot carry: cf = reset, BC = 0
    ret

; out = a * b mod 2p, by product scanning. u[0..63] = a * b goes to _product, then _BigIntMulFold (relocated) folds the
; high half with x38 into [0, 2^256) and copies to out. a and b are copied to _x25519_acopy/_x25519_bcopy in the window
; (faster data reads; fixed displacements). Column k (0..62) adds a[i] * b[k-i] to the 24-bit accumulator HL (at most
; 32 * 0xFE01 + 2^16 < 2^24, so nothing is lost), stores u[k] = L and shifts HL right 8 through _x25519_cell, whose byte
; 3 stays 0. Every call target, displacement and base step depends on k only. out may alias a or b: out is written only
; by the fold's copy-out.
;   phase 1 (k <= 31): IX = acopy + k - 31, IY = bcopy + 31, terms n = 31 - k .. 31
;   phase 2 (k >= 32): IX = acopy,          IY = bcopy + k,  terms n = k - 31 .. 31
; Inputs:
;   DE = out
;   IY = a mod 2p
;   HL = b mod 2p
; Outputs:
;   BC = 0
;   DE = INT_SIZE - 2
;   HL = out + INT_SIZE - 1
;   IX = preserved, IY = ?
.macro X25519_MCOL k
.if \k < 32
    call    _x25519_mac_end - 9 * (\k + 1)
    ld      (ix + (_product - _x25519_acopy + 31)), l       ; u[k]
    ld      (ix + (_x25519_cell - _x25519_acopy + 31 - \k)), hl
    ld      hl, (ix + (_x25519_cell - _x25519_acopy + 32 - \k)) ; HL >>= 8
  .if \k < 31
    inc     ix
  .else
    inc     iy                  ; IX = acopy, IY = b + 32
  .endif
.else
    call    _x25519_mac_end - 9 * (63 - \k)
    ld      (ix + (_product - _x25519_acopy + \k)), l       ; u[k]
    ld      (ix + (_x25519_cell - _x25519_acopy)), hl
    ld      hl, (ix + (_x25519_cell - _x25519_acopy + 1))   ; HL >>= 8
    inc     iy
.endif
.endm

_BigIntMul:
    push    de                  ; out, popped by _BigIntMulFold
    push    ix
    push    hl
    lea     hl, iy + 0
    ld      de, _x25519_acopy
    ld      bc, INT_SIZE
    ldir                        ; acopy = a, BC = 0, DE = bcopy
    pop     hl
    ld      c, INT_SIZE
    ldir                        ; bcopy = b, BC = 0
    ld      iy, _x25519_bcopy + 31
    ld      ix, _x25519_acopy - 31
    or      a, a
    sbc     hl, hl
    ld      (ix + (_x25519_cell - _x25519_acopy + 31 + 3)), l ; cell[3] = 0 (shared overlay)
.irp k, 0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16,17,18,19,20,21,22,23,24,25,26,27,28,29,30,31
    X25519_MCOL \k
.endr
.irp k, 32,33,34,35,36,37,38,39,40,41,42,43,44,45,46,47,48,49,50,51,52,53,54,55,56,57,58,59,60,61,62
    X25519_MCOL \k
.endr
    ld      (ix + (_product - _x25519_acopy + 63)), l       ; u[63]
    pop     ix
    ld      hl, _product + INT_SIZE
    ld      de, _product
    xor     a, a
    jp      _BigIntMulFold

; out = a^2 mod 2p, by product scanning with doubled cross terms; same u[0..63], fold and exit contract as _BigIntMul.
; Column k (0..62) adds 2 a[i] a[k-i] for i < k-i through _x25519_sqr (c = number of such pairs, entry
; _x25519_sqr_end - 10 * c), then a[k/2]^2 for even k. HL <= 2 * 16 * 0xFE01 + 0xFE01 + 2^16 < 2^24. With
; o = (k + 1) / 2 - 16: IX = acopy + o and IY = acopy + k - o, so pair n is a[o + n] * a[k - o - n]
; (n = 16 - c .. 15) and the diagonal is (ix + 16). IX steps after even k, IY after odd k. Every call target and
; displacement depends on k only. out may alias a: a is copied to acopy and out is written only by the fold.
; Inputs:
;   DE = out
;   HL = a mod 2p
; Outputs:
;   BC = 0
;   DE = INT_SIZE - 2
;   HL = out + INT_SIZE - 1
;   IX = preserved, IY = ?
.macro X25519_SCOL k
.if \k < 32
  .set .Lsc, (\k + 1) / 2
.else
  .set .Lsc, (63 - \k) / 2
.endif
.set .Lso, (\k + 1) / 2 - 16
.if .Lsc > 0
    call    _x25519_sqr_end - 10 * .Lsc
.endif
.if (\k & 1) == 0
    ld      d, (ix + 16)
    ld      e, d
    mlt     de                  ; DEU = 0
    add     hl, de              ; + a[k/2]^2
.endif
    ld      (ix + (_product - _x25519_acopy + \k - .Lso)), l     ; u[k]
    ld      (ix + (_x25519_cell - _x25519_acopy - .Lso)), hl
    ld      hl, (ix + (_x25519_cell - _x25519_acopy + 1 - .Lso)) ; HL >>= 8
.if \k < 62
  .if (\k & 1) == 0
    inc     ix
  .else
    inc     iy
  .endif
.endif
.endm

_BigIntSqr:
    push    de                  ; out, popped by _BigIntMulFold
    push    ix
    ld      de, _x25519_acopy
    ld      bc, INT_SIZE
    ldir                        ; acopy = a, BC = 0
    ld      ix, _x25519_acopy - 16
    ld      iy, _x25519_acopy + 16
    or      a, a
    sbc     hl, hl
    ld      (ix + (_x25519_cell - _x25519_acopy + 16 + 3)), l ; cell[3] = 0 (shared overlay)
.irp k, 0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16,17,18,19,20,21,22,23,24,25,26,27,28,29,30,31
    X25519_SCOL \k
.endr
.irp k, 32,33,34,35,36,37,38,39,40,41,42,43,44,45,46,47,48,49,50,51,52,53,54,55,56,57,58,59,60,61,62
    X25519_SCOL \k
.endr
    ld      (ix + (_product - _x25519_acopy + 63 - 15)), l  ; u[63]
    pop     ix
    ld      hl, _product + INT_SIZE
    ld      de, _product
    xor     a, a
    jp      _BigIntMulFold

    .section .x25519.reloc, "ax", @progbits

_x25519_reloc_run_start:
_BigIntSwap:
; Eventually swaps 2 big integers based on the carry flag. Performs the swap in constant time to prevent timing attacks
; Inputs:
;    C = swap ? 0xFF : 0
;   DE = a
;   HL = b
;  IYH = loop count / 2
; Outputs:
;  BCU = ?
;    B = ?
;    C = swap ? 0xFF : 0
;   DE = a + INT_SIZE (+ INT_SIZE)
;   HL = b + INT_SIZE (+ INT_SIZE)

.swapLoop:
.rept 2
    ld      a, (de)         ; t = c & (a[i] ^ b[i])
    xor     a, (hl)
    and     a, c
    ld      b, a
    xor     a, (hl)         ; b[i] ^= t
    ld      (hl), a
    ld      a, (de)         ; a[i] ^= t
    xor     a, b
    ld      (de), a
    inc     hl
    inc     de
.endr
    dec     iyh
    jr      nz, .swapLoop
    ret

_x25519_mac:
; 32-term MAC block: term n is HL += (ix + n) * (iy - n). Each term is 9 bytes, so the entry for a c-term column is
; _x25519_mac_end - 9 * c. Uses D, E, HL; reads IX, IY. HL stays < 2^24 (see _BigIntMul).
.irp n, 0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16,17,18,19,20,21,22,23,24,25,26,27,28,29,30,31
    ld      d, (ix + \n)
    ld      e, (iy - \n)
    mlt     de                  ; DEU = 0
    add     hl, de
.endr
_x25519_mac_end:
    ret

_x25519_sqr:
; 16-term doubling MAC block: term n is HL += 2 (ix + n) * (iy - n). Each term is 10 bytes, so the entry for a c-term
; column is _x25519_sqr_end - 10 * c. Uses D, E, HL; reads IX, IY. HL stays < 2^24 (see _BigIntSqr).
.irp n, 0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15
    ld      d, (ix + \n)
    ld      e, (iy - \n)
    mlt     de                  ; DEU = 0
    add     hl, de
    add     hl, de
.endr
_x25519_sqr_end:
    ret

; For the lower 32 bytes of the product, calculate sum(38 * product[i + 32]) and add to product + 32 directly
_BigIntMulFold:
; Entered from _BigIntMul (.text) with HL = _product + INT_SIZE, DE = _product, A = 0, cf = reset, out on the stack.
.addMul38Loop:
.irp i, 0,1,2,3
    ld      c, (hl)
    ld      b, 2 * P_OFFSET
    mlt     bc
    adc     a, c
    ld      c, a            ; Temporarily save a
    adc     a, b            ; b + cf -> b
    sub     a, c
    ld      b, a
    ld      a, (de)         ; Restore a and add (de) to (hl)
    add     a, c
    ld      (hl), a
    inc     de
    ld      a, b
.if \i != 3
    inc     hl
.endif
.endr
    inc     l               ; l = 0 -> stop, since then it's _product + INT_SIZE * 2 = 0xE30B00 (linker-asserted)
    jr      nz, .addMul38Loop

; Propagate the last carry byte back to the first value and store to out directly
    adc     a, l
    ld      c, a
    ld      b, 2 * P_OFFSET
    mlt     bc
    ld      a, (de)
    add     a, c
    ld      c, l            ; c -> 0
    pop     hl              ; hl -> out, de -> _product + INT_SIZE
    ld      (hl), a
    inc     hl
    inc     de
    ld      a, (de)
    adc     a, b
    ld      (hl), a
    ld      b, (INT_SIZE - 2) / 6
.addLoop:
.rept 6
    inc     hl
    inc     de
    ld      a, (de)
    adc     a, c
    ld      (hl), a
.endr
    djnz    .addLoop
; The second x38 fold overflowed iff cf. The stored low 256 bits are then < 38 * 38, so adding 38 needs two bytes and
; cannot carry out. Exits with cf = reset, BC = 0, HL = out + INT_SIZE - 1 (DE is not preserved).
    sbc     a, a
    and     a, 2 * P_OFFSET ; a -> cf ? 38 : 0
    ld      de, -(INT_SIZE - 1)
    add     hl, de          ; hl -> out
    add     a, (hl)
    ld      (hl), a
    inc     hl
    ld      a, (hl)
    adc     a, b
    ld      (hl), a
    ld      de, INT_SIZE - 2
    add     hl, de
    ret

_x25519_x1Mul:
; Ladder x1 multiply slot (DE = out, IY = a, HL = x1): the target is written after the copy by _tls_x25519_secret from
; IY at entry, _BigIntMul for _tls_x25519_secret and _x25519_mul9 for _tls_x25519_publickey (public selection).
    jp      0

_x25519_reloc_code_a_end:

; Window data area: not copied in, written before every read, wiped on exit. Placed so _product ends at 0xE30B00 (a
; 256-byte boundary, which _BigIntMulFold needs), with code block B after it; the whole member must stay inside the
; documented 1020-byte cursorImage (0xE30800..0xE30BFB). Both are checked by linker ASSERTs (on the exported
; _x25519_product_end and on _x25519_reloc_run_end). Live only within one multiply, square or normalisation.
; All offsets must stay within IX displacement range of _x25519_acopy (checked by the assembler).
.equ X25519_WIN_DATA_SIZE, 4 + INT_SIZE * 4
.equ X25519_PRODUCT_END_OFFSET, 0x300
    .space  X25519_PRODUCT_END_OFFSET - X25519_WIN_DATA_SIZE - (_x25519_reloc_code_a_end - _x25519_reloc_run_start)
_x25519_win_data:
_x25519_cell:
    .space  4
_x25519_acopy:
    .space  INT_SIZE
_x25519_bcopy:
    .space  INT_SIZE
_product:
    .space  INT_SIZE * 2
_x25519_product_end:
_x25519_reloc_code_b_start:

_BigIntAdd:
; Performs an inline addition between two big integers mod 2p, and returns the result in the first num with mod 2p.
; Inputs:
;   cf = reset
;   DE = out, a mod 2p (one of _a.._f)
;   HL = b mod 2p
; Outputs:
;  BCU = untouched
;    B = 0
;    C = 0
;   DE = out + INT_SIZE
;   HL = out + INT_SIZE - 1

    ld      b, INT_SIZE / 8
.addLoop1:
.rept 8
    ld      a, (de)         ; out[i] = a[i] + b[i] + carry
    adc     a, (hl)
    ld      (de), a
    inc     hl
    inc     de
.endr
    djnz    .addLoop1
    sbc     a, a
    and     a, 2 * P_OFFSET ; a -> cf ? 38 : 0
    ld      hl, -INT_SIZE
    add     hl, de          ; hl -> out
    add     a, (hl)
    ld      (hl), a
    ld      c, b
    ld      b, (INT_SIZE - 2) / 6
.addLoop2:
.rept 6
    inc     hl
    ld      a, (hl)
    adc     a, c
    ld      (hl), a
.endr
    djnz    .addLoop2
; Last ripple byte. A carry out means a + b >= 2^257 - 38, leaving a stored value < 38, so one more +38 on byte 0
; cannot carry (cf = reset on exit).
    inc     hl
    ld      a, (hl)
    adc     a, c
    ld      (hl), a
    sbc     a, a
    and     a, 2 * P_OFFSET ; a -> cf ? 38 : 0
    ld      hl, -INT_SIZE
    add     hl, de          ; hl -> out
    add     a, (hl)
    ld      (hl), a
    ld      l, e            ; out and out + INT_SIZE share a page (_a.._f, see _x25519_invChain)
    dec     l               ; hl -> out + INT_SIZE - 1, keeps cf
    ret

_BigIntSub:
; Performs an inline subtraction between two big integers mod 2p, and returns the result in the first num in mod 2p again.
; Inputs:
;   cf = reset
;   DE = out, a mod 2p (one of _a.._f)
;   HL = b mod 2p
; Outputs:
;  BCU = untouched
;    B = 0
;    C = 0
;   DE = out + INT_SIZE
;   HL = out + INT_SIZE - 1

    ld      b, INT_SIZE / 4
.subLoop1:
.rept 4
    ld      a, (de)         ; out[i] = a[i] - b[i] - carry
    sbc     a, (hl)
    ld      (de), a
    inc     hl
    inc     de
.endr
    djnz    .subLoop1

; Now out is in the range (-2^255+19, 2^255-19). If the carry flag is set, the value is "negative", but we can easily
; calculate a mod 2p by subtracting 38 from the entire value, such that the output is always [0, 2p).
    sbc     a, a
    and     a, 2 * P_OFFSET ; a -> cf ? 38 : 0
    ld      hl, -INT_SIZE
    add     hl, de          ; hl -> out
    ld      c, a
    ld      a, (hl)
    sub     a, c
    ld      (hl), a
    ld      c, b
    ld      b, (INT_SIZE - 2) / 6
.subLoop2:
.rept 6
    inc     hl
    ld      a, (hl)
    sbc     a, c
    ld      (hl), a
.endr
    djnz    .subLoop2
; Last ripple byte. A borrow out leaves a stored value >= 2^256 - 38 (byte 0 >= 0xDA), so one more -38 on byte 0
; cannot borrow (cf = reset on exit).
    inc     hl
    ld      a, (hl)
    sbc     a, c
    ld      (hl), a
    sbc     a, a
    and     a, 2 * P_OFFSET ; a -> cf ? 38 : 0
    ld      hl, -INT_SIZE
    add     hl, de          ; hl -> out
    ld      c, a
    ld      a, (hl)
    sub     a, c
    ld      (hl), a
    ld      c, b            ; c -> 0
    ld      l, e            ; out and out + INT_SIZE share a page (_a.._f, see _x25519_invChain)
    dec     l               ; hl -> out + INT_SIZE - 1, keeps cf
    ret

_x25519_reloc_code_end:
_x25519_reloc_run_end:

.if X25519_STANDALONE
    .section .x25519.data, "aw", @progbits
.else
    .section .crypto_scratch.x25519, "aw", @nobits
.endif

; Duplicate of the input point, but with msb reset
_point:
    .space  INT_SIZE
; Used for scalar
_clamped:
    .space  INT_SIZE
_a:
    .space  INT_SIZE
_c:
    .space  INT_SIZE
_b:
    .space  INT_SIZE
_d:
    .space  INT_SIZE
_e:
    .space  INT_SIZE
_f:
    .space  INT_SIZE
_x25519_scratch_end:

    .section .rodata

_9:
    .db     0x09, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00
    .db     0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00
    .db     0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00
    .db     0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00
