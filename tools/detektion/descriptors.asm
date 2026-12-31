; descriptors.asm — SLDT/STR fuer x64.
; MSVC kann im x64-Modus kein Inline-Asm, daher dieser MASM-Stub.
; Bauen:  ml64 /nologo /c descriptors.asm   ->  descriptors.obj
;
; Beide Instruktionen sind in User-Mode erlaubt (nicht privilegiert) und
; liefern den aktuellen LDT- bzw. TR-Selektor. Rueckgabewert in AX.

.code

read_ldt PROC
    xor eax, eax
    sldt ax
    ret
read_ldt ENDP

read_tr PROC
    xor eax, eax
    str ax
    ret
read_tr ENDP

END
