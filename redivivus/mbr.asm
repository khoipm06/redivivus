; Redivivus clean-room MBR boot code (16-bit real mode)
;
; Original work written for redivivus. It is NOT derived from, or a copy of,
; Microsoft's boot code (bootsect.exe / bootmgr MBR). It implements the same
; publicly documented mechanism: scan the four primary partition entries at
; 0x7dbe for the 0x80 boot flag, load the active partition's boot sector at
; 0x0000:0x7c00 via int 13h EDD packet read, then jump to it.
;
; Loaded by the BIOS/SeaBIOS at 0x0000:0x7c00. First relocates itself to
; 0x0600 (the VBR load target 0x7c00 would overwrite it), then proceeds.
; Error messages go to int 10h teletype and, for testability, to the Bochs /
; QEMU debugcon port 0xE9 (harmless on real hardware).
;
; This file is the human-readable reference for the bytes embedded as
; MBR_CODE in redivivus/mbr.py. The embedded bytes are canonical; tests
; (tests/test_mbr.py) verify they boot under qemu. Assemble with nasm at
; your own risk — re-encoding and re-verifying is on you.
[BITS 16]
[ORG 0x0600]   ; executes after self-relocation

        ; --- relocation prologue (executes at 0x7c00) ---
start:
        cli
        xor     ax, ax
        mov     ds, ax
        mov     es, ax
        mov     ss, ax
        mov     sp, 0x7c00
        mov     si, 0x7c00        ; source = loaded MBR
        mov     di, 0x0600        ; destination = relocated MBR
        mov     cx, 512 / 2
        cld
        rep     movsw
        mov     sp, 0x0600
        sti
        jmp     0x0000:relocated

relocated:
        mov     [boot_drive], dl  ; BIOS boot drive number

        ; --- find active partition ---
        mov     si, 0x7dbe        ; first partition entry
        mov     cx, 4
scan_loop:
        cmp     byte [si], 0x80
        je      part_found
        add     si, 16
        loop    scan_loop
        mov     si, msg_no_active
        call    print_str
halt_forever:
        hlt
        jmp     halt_forever

part_found:
        ; --- DAP: load 1 sector LBA -> 0x0000:0x7c00 ---
        mov     word [dap_count], 1
        mov     word [dap_off], 0x7c00
        mov     word [dap_seg], 0
        mov     eax, [si + 8]     ; LBA of partition
        mov     [dap_lba_lo], eax
        mov     dword [dap_lba_hi], 0
        mov     si, dap
        mov     dl, [boot_drive]
        mov     ah, 0x42          ; int 13h AH=42h: extended read
        int     0x13
        jc      disk_error
        jmp     0x0000:0x7c00     ; jump to VBR

disk_error:
        mov     si, msg_disk_err
        call    print_str
        jmp     halt_forever

print_str:
        mov     dx, 0x00e9        ; debugcon (ignored on real HW)
print_loop:
        lodsb
        or      al, al
        jz      print_done
        out     dx, al
        mov     ah, 0x0e
        mov     bh, 0
        int     0x10
        jmp     print_loop
print_done:
        ret

msg_no_active:  db "No active partition", 13, 10, 0
msg_disk_err:   db "Disk read error", 13, 10, 0
boot_drive:     db 0
dap:
    dap_size:   db 0x10
    dap_resv:   db 0x00
    dap_count:  dw 0
    dap_off:    dw 0
    dap_seg:    dw 0
    dap_lba_lo: dd 0
    dap_lba_hi: dd 0
