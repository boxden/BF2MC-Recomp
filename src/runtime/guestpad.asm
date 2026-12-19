; Occupies the first 0x4A7000 bytes of the host .text section. The PE loader
; reserves the whole SizeOfImage range at 0x00010000 before ntdll maps NLS
; code-page files, creates the heap or the initial thread stack, so the guest
; XBE image (0x10000..0x4A7760, base 0x10000) gets a conflict-free range.
; Host code and data are linked after this pad (RVA >= 0x4A8000) and are never
; overwritten by the guest image copy.
;
; The name ".text$A" merges into .text and sorts before the compiler's
; ".text$mn" contribution, so the pad is placed at the start of .text instead
; of after the host code. Attributes must match .text exactly or the linker
; keeps it as a separate (later) section.
.386
.model flat, c
OPTION DOTNAME

.text$A SEGMENT ALIGN(16) PUBLIC 'CODE'
PUBLIC g_guestpad
g_guestpad LABEL BYTE
    db 04A7000h DUP (0)
.text$A ENDS

END
