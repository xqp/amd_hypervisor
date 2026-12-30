// The portal blob: copied verbatim into two guest-physical pages by
// `Portal::place`. Everything below runs under firmware's own page tables,
// as firmware itself, so it must not reference any host virtual address —
// only the guest-physical parameter page reached via `rip`-relative
// addressing, and the pointers that page carries.
.section .text.pulzar_portal, "ax"
.balign 4096

// Entry point. The loader resumes the guest here instead of where firmware
// was captured, with rip pointing at the first byte of this page.
.globl pulzar_portal_start
pulzar_portal_start:
    // r11 -> the parameter page, one page after this one. Every later use of
    // the system table, image handles, state, and original service is relative
    // to this pointer.
    lea r11, [rip + pulzar_portal_data]

    // rbx -> firmware's boot-services table, read from the live system table
    // rather than baked into the blob, since the portal is position-
    // independent and carries no addresses of its own.
    mov rbx, [r11 + {SYSTEM_TABLE}]
    mov rbx, [rbx + {SYSTEM_BOOT_SERVICES}]

    // Patch the table: replace ExitBootServices with the wrapper below, so
    // the host is told the instant firmware's services stop existing. The
    // guest's own copy of the pointer is what gets overwritten here — the
    // boot manager will call this wrapper without knowing it changed.
    lea rax, [rip + pulzar_portal_exit_boot_services]
    mov [rbx + {BOOT_EXIT_BOOT_SERVICES}], rax

    // UEFI tables carry a CRC32 of their own bytes; having just modified one
    // field, that checksum is now wrong and must be recomputed before
    // anything else is allowed to read the table, or firmware and the boot
    // manager may reject it as corrupt. The field being hashed is zeroed
    // first, per the algorithm boot services use to derive it.
    mov dword ptr [rbx + {HEADER_CRC}], 0

    // CalculateCrc32(this = rbx, DataSize = header.size, &Crc32) via the
    // Microsoft x64 ABI: rcx/rdx/r8/r9 are the first four arguments, and
    // 32 bytes of shadow space are reserved below rsp for the callee even
    // though UEFI is Microsoft-ABI, matching the convention `uefi_raw`
    // assumes throughout this crate.
    // Keep the captured stack layout intact: this entry is a jump into
    // firmware's live call chain, not a normal function entry we may realign.
    sub rsp, 48
    mov rcx, rbx
    mov edx, dword ptr [rbx + {HEADER_SIZE}]
    lea r8, [rsp + 32]
    mov rax, [rbx + {BOOT_CALCULATE_CRC32}]
    call rax
    mov r9d, dword ptr [rsp + 32]
    add rsp, 48

    // A failing CalculateCrc32 means the table cannot be trusted enough to
    // hand back to firmware at all; there is no safe way to continue, so the
    // guest is parked rather than risk starting the boot manager against a
    // table firmware will refuse, or worse, silently misread.
    test rax, rax
    jnz pulzar_portal_halt
    mov dword ptr [rbx + {HEADER_CRC}], r9d

    // This is still a jump into the captured firmware stack. Save its exact
    // position while making one ordinary call aligned as the ABI asks; the
    // callee builds its own frame and shadow space.
    push rbp
    mov rbp, rsp
    and rsp, -16
    call pulzar_portal_modify_variable
    call pulzar_portal_modify_setupmode
    mov rsp, rbp
    pop rbp

    // StartImage(ImageHandle, &ExitDataSize, &ExitData). The guest image
    // handle comes from the parameter page rather than a register firmware
    // left it in, since the portal does not rely on any state from before
    // the loader captured it. ExitDataSize/ExitData are zeroed and discarded:
    // the host only cares whether control returns here at all, not why.
    lea r11, [rip + pulzar_portal_data]
    sub rsp, 48
    mov rcx, [r11 + {GUEST_IMAGE_HANDLE}]
    mov qword ptr [rsp + 32], 0
    mov qword ptr [rsp + 40], 0
    lea rdx, [rsp + 32]
    lea r8, [rsp + 40]
    mov rax, [rbx + {BOOT_START_IMAGE}]
    call rax
    add rsp, 48

    // StartImage is not supposed to return: a successful boot manager takes
    // the machine and never comes back. If execution reaches this point,
    // that transfer failed, and the host needs to know rather than watch the
    // guest run off into whatever StartImage left behind. rax still holds
    // StartImage's own EFI_STATUS, untouched since the call, so the host
    // gets it for free by reading rax alongside this notification.
    mov rdx, {START_RETURNED}
    vmmcall

// Reached only when the guest cannot be handed back safely. There is
// nothing left to attempt, so the processor is stopped for good; `hlt` is
// re-issued in a loop in case of a spurious wake.
.globl pulzar_portal_halt
pulzar_portal_halt:
    cli
1:
    hlt
    jmp 1b

// Installed in place of firmware's real ExitBootServices. Firmware and the
// boot manager see an ordinary function at this address and call it with the
// ordinary ExitBootServices arguments already in rcx/rdx. Those arguments are
// preserved while the first call unloads the loader and notifies the host.
.globl pulzar_portal_exit_boot_services
pulzar_portal_exit_boot_services:
    // r11 is caller-saved by convention but is still in active use by the
    // caller's own code around this call site, so it is preserved rather
    // than assumed free, then reloaded with the parameter-page pointer this
    // wrapper needs.
    push r11
    push rcx
    push rdx
    lea r11, [rip + pulzar_portal_data]

    // The first call unloads the loader while boot services are still live.
    // UnloadImage changes the memory map, so the real EBS call below is
    // expected to reject this attempt and make the guest retry with a fresh key.
    cmp qword ptr [r11 + {LOADER_STATE}], {LOADER_PENDING}
    jne 1f
    mov rax, [r11 + {SYSTEM_TABLE}]
    mov rax, [rax + {SYSTEM_BOOT_SERVICES}]
    sub rsp, 32
    mov rcx, [r11 + {LOADER_IMAGE_HANDLE}]
    call qword ptr [rax + {BOOT_UNLOAD_IMAGE}]
    add rsp, 32
    test rax, rax
    jnz 0f
    mov rdx, {LOADER_UNLOADED}
    vmmcall
    jmp 1f
0:
    // Deletion is best effort. The host records the EFI status in rax and
    // marks the portal so retries never call UnloadImage a second time.
    mov rdx, {LOADER_SKIPPED}
    vmmcall
1:
    // UnloadImage follows the firmware ABI and may destroy every volatile
    // register, including r11. Rebuild the portal pointer before reading the
    // saved ExitBootServices target below.
    lea r11, [rip + pulzar_portal_data]
    pop rdx
    pop rcx

    // Call through to firmware's real ExitBootServices, exactly as if the
    // wrapper were not here, aside from the shadow space this call site owes
    // its callee under the same convention used above.
    sub rsp, 32
    call qword ptr [r11 + {ORIGINAL_EXIT_BOOT_SERVICES}]
    add rsp, 32
    // A nonzero EFI_STATUS means boot services did not actually exit — the
    // memory map the guest passed was stale and firmware is asking for it to
    // be rebuilt and retried. Nothing observable to the host has happened
    // yet, so this call is silently passed back to let the guest retry.
    test rax, rax
    jnz 2f

    // Success: this is the one and only moment firmware's services are
    // guaranteed gone for good, since ExitBootServices cannot meaningfully
    // fail after returning success. The host learns this here rather than by
    // guessing at it from the guest's later behavior.
    mov rdx, {EXIT_SUCCEEDED}
    vmmcall
2:
    pop r11
    ret

// The one read the portal makes of firmware's SecureBoot variable, before
// StartImage, into a page only this read is using. Both vmmcalls gate on the
// host: the reply to the first says the page's write trap is armed, and the
// reply to the second that the page has been given back, so firmware frees a
// page it knows it offered and never one the tables still speak for. Any
// failure along the way sets the flag carried in RBX, and the flag is what
// sends the boot through the console message and the stall below — a success
// prints nothing and pauses nothing. RBX is the only nonvolatile register
// used here; RSI, RDI and the rest stay exactly as the caller left them.
pulzar_portal_modify_variable:
    push rbx
    // Stack frame, in bytes: [rsp + 0..31] shadow space, [rsp + 32] the fifth
    // argument GetVariable takes (Buffer), [rsp + 40] the allocated page,
    // [rsp + 48] the DataSize GetVariable takes its input length from and
    // answers in. 64 bytes keeps every call below on an aligned stack, which
    // pushing RBX above finished for the entry the caller's call did not.
    sub rsp, 64
    xor ebx, ebx
    mov qword ptr [rsp + 40], 0

    // AllocatePages(AnyPages, BootServicesData, VARIABLE_PAGES, &page). The
    // destination is offered out of firmware's own data memory, and its whole
    // lifetime — allocated and freed here — ends before StartImage runs, so
    // the type it is taken under never outlives the offer.
    lea r11, [rip + pulzar_portal_data]
    mov rax, [r11 + {SYSTEM_TABLE}]
    mov rax, [rax + {SYSTEM_BOOT_SERVICES}]
    mov ecx, {ALLOCATE_ANY_PAGES}
    mov edx, {BOOT_SERVICES_DATA}
    mov r8d, {VARIABLE_PAGES}
    lea r9, [rsp + 40]
    call qword ptr [rax + {BOOT_ALLOCATE_PAGES}]
    test rax, rax
    jnz .Lvariable_failed

    // The destination is initialized before the host takes its translation
    // away, so the first store into the trapped page is the copy itself.
    mov rcx, [rsp + 40]
    mov byte ptr [rcx], 0
    // Each notification is entered with EAX zero rather than a hypercall
    // number, the contract the host checks the two relocated sites against.
    mov rdx, {VARIABLE_ARM}
    xor eax, eax
// The host's relocation symbols: the variable notifications are answered only
// at exactly these instructions, which `Portal::notification_at` locates.
.globl pulzar_portal_variable_arm
pulzar_portal_variable_arm:
    vmmcall
    test rax, rax
    jnz .Lvariable_failed_free

    // GetVariable(Name, VendorGuid, NULL, &DataSize, Page), with DataSize
    // handed in as the one byte asked for and firmware answering through it;
    // both halves travel to the host with the completion. Firmware may
    // clobber every volatile register, so table pointers are rebuilt each
    // time.
    lea r11, [rip + pulzar_portal_data]
    mov rax, [r11 + {SYSTEM_TABLE}]
    mov rax, [rax + {SYSTEM_RUNTIME_SERVICES}]
    lea rcx, [r11 + {VARIABLE_NAME}]
    lea rdx, [r11 + {VARIABLE_VENDOR}]
    xor r8d, r8d
    mov qword ptr [rsp + 48], {VARIABLE_DATA_BYTES}
    lea r9, [rsp + 48]
    mov r10, [rsp + 40]
    mov [rsp + 32], r10
    call qword ptr [rax + {RUNTIME_GET_VARIABLE}]

    // The completion runs whatever the read answered: only its host reply
    // promises that the page's translation has been given back, and the page
    // must not be freed before that. Its arguments are the EFI status in RCX
    // and the size firmware left in R8; anything but success with exactly one
    // byte sets the flag.
    mov rcx, rax
    mov r8, [rsp + 48]
    test rcx, rcx
    setne bl
    cmp r8, {VARIABLE_DATA_BYTES}
    je .Lvariable_complete
    mov ebx, 1
.Lvariable_complete:
    mov rdx, {VARIABLE_COMPLETE}
    xor eax, eax
.globl pulzar_portal_variable_complete
pulzar_portal_variable_complete:
    vmmcall
    test rax, rax
    jz .Lvariable_free
.Lvariable_failed_free:
    mov ebx, 1
.Lvariable_free:
    // Both notifications are replied to only after the host has given the
    // page back, so freeing it here owes the tables nothing.
    lea r11, [rip + pulzar_portal_data]
    mov rax, [r11 + {SYSTEM_TABLE}]
    mov rax, [rax + {SYSTEM_BOOT_SERVICES}]
    mov rcx, [rsp + 40]
    mov edx, {VARIABLE_PAGES}
    call qword ptr [rax + {BOOT_FREE_PAGES}]
    // A free that failed is a failure like the rest, and lands in the same
    // reporting; only when the whole transaction sat clean does the boot go
    // on without a word.
    test rax, rax
    jnz .Lvariable_failed
    test ebx, ebx
    jz .Lvariable_return
.Lvariable_failed:
    // A missing console must not stop boot or prevent the failure delay.
    lea r11, [rip + pulzar_portal_data]
    mov rax, [r11 + {SYSTEM_TABLE}]
    mov rcx, [rax + {SYSTEM_CON_OUT}]
    test rcx, rcx
    jz .Lvariable_stall
    lea rdx, [r11 + {VARIABLE_FAILURE_MESSAGE}]
    call qword ptr [rcx + {CONSOLE_OUTPUT_STRING}]
.Lvariable_stall:
    lea r11, [rip + pulzar_portal_data]
    mov rax, [r11 + {SYSTEM_TABLE}]
    mov rax, [rax + {SYSTEM_BOOT_SERVICES}]
    mov ecx, {VARIABLE_FAILURE_STALL}
    call qword ptr [rax + {BOOT_STALL}]
.Lvariable_return:
    add rsp, 64
    pop rbx
    ret

// The second read, of firmware's SetupMode variable, into its own one-use
// page. An exact copy of the SecureBoot read above in shape and contract —
// its own two relocated call sites, its own output page, the same RBX flag
// and failure path — differing only in which variable name it hands
// GetVariable. The host answers these notifications against a separate
// transaction and shadows the byte to SetupMode's own replacement.
pulzar_portal_modify_setupmode:
    push rbx
    sub rsp, 64
    xor ebx, ebx
    mov qword ptr [rsp + 40], 0

    // AllocatePages(AnyPages, BootServicesData, VARIABLE_PAGES, &page).
    lea r11, [rip + pulzar_portal_data]
    mov rax, [r11 + {SYSTEM_TABLE}]
    mov rax, [rax + {SYSTEM_BOOT_SERVICES}]
    mov ecx, {ALLOCATE_ANY_PAGES}
    mov edx, {BOOT_SERVICES_DATA}
    mov r8d, {VARIABLE_PAGES}
    lea r9, [rsp + 40]
    call qword ptr [rax + {BOOT_ALLOCATE_PAGES}]
    test rax, rax
    jnz .Lsetupmode_failed

    mov rcx, [rsp + 40]
    mov byte ptr [rcx], 0
    mov rdx, {SETUPMODE_ARM}
    xor eax, eax
.globl pulzar_portal_setupmode_arm
pulzar_portal_setupmode_arm:
    vmmcall
    test rax, rax
    jnz .Lsetupmode_failed_free

    // GetVariable(SetupModeName, VendorGuid, NULL, &DataSize, Page). Same
    // vendor as the first read; only the name differs.
    lea r11, [rip + pulzar_portal_data]
    mov rax, [r11 + {SYSTEM_TABLE}]
    mov rax, [rax + {SYSTEM_RUNTIME_SERVICES}]
    lea rcx, [r11 + {SETUPMODE_NAME}]
    lea rdx, [r11 + {VARIABLE_VENDOR}]
    xor r8d, r8d
    mov qword ptr [rsp + 48], {VARIABLE_DATA_BYTES}
    lea r9, [rsp + 48]
    mov r10, [rsp + 40]
    mov [rsp + 32], r10
    call qword ptr [rax + {RUNTIME_GET_VARIABLE}]

    mov rcx, rax
    mov r8, [rsp + 48]
    test rcx, rcx
    setne bl
    cmp r8, {VARIABLE_DATA_BYTES}
    je .Lsetupmode_complete
    mov ebx, 1
.Lsetupmode_complete:
    mov rdx, {SETUPMODE_COMPLETE}
    xor eax, eax
.globl pulzar_portal_setupmode_complete
pulzar_portal_setupmode_complete:
    vmmcall
    test rax, rax
    jz .Lsetupmode_free
.Lsetupmode_failed_free:
    mov ebx, 1
.Lsetupmode_free:
    lea r11, [rip + pulzar_portal_data]
    mov rax, [r11 + {SYSTEM_TABLE}]
    mov rax, [rax + {SYSTEM_BOOT_SERVICES}]
    mov rcx, [rsp + 40]
    mov edx, {VARIABLE_PAGES}
    call qword ptr [rax + {BOOT_FREE_PAGES}]
    test rax, rax
    jnz .Lsetupmode_failed
    test ebx, ebx
    jz .Lsetupmode_return
.Lsetupmode_failed:
    lea r11, [rip + pulzar_portal_data]
    mov rax, [r11 + {SYSTEM_TABLE}]
    mov rcx, [rax + {SYSTEM_CON_OUT}]
    test rcx, rcx
    jz .Lsetupmode_stall
    lea rdx, [r11 + {VARIABLE_FAILURE_MESSAGE}]
    call qword ptr [rcx + {CONSOLE_OUTPUT_STRING}]
.Lsetupmode_stall:
    lea r11, [rip + pulzar_portal_data]
    mov rax, [r11 + {SYSTEM_TABLE}]
    mov rax, [rax + {SYSTEM_BOOT_SERVICES}]
    mov ecx, {VARIABLE_FAILURE_STALL}
    call qword ptr [rax + {BOOT_STALL}]
.Lsetupmode_return:
    add rsp, 64
    pop rbx
    ret

// The parameter page: the only guest-physical addresses this blob knows,
// filled in by `Portal::fill` after the blob itself is copied. Nothing here
// is read before `pulzar_portal_start` runs, so the initial zeros below are
// never observed — they exist only so the layout matches `Parameters`
// exactly, with no gap the blob could read uninitialized.
.balign 4096
.globl pulzar_portal_data
pulzar_portal_data:
    .zero {PARAMETERS_SIZE}

// Marks the end of the reservation `Portal::place` copies and bounds-checks
// against; nothing is emitted here, only the symbol `blob()` measures against
// `pulzar_portal_start` to know how many bytes to copy.
.globl pulzar_portal_end
pulzar_portal_end:
