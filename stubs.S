.data

.global jmp_abs_data
.global jmp_abs_dst
.global jmp_abs_data_end

jmp_abs_data:
jmp *jmp_abs_dst(%rip)
jmp_abs_dst:
.quad 0
jmp_abs_data_end:


.global inject_data
.global pinjectlibstr
.global pLoadLibraryA
.global pVirtualFree
.global inject_data_end

inject_data:
/*
 * Align stack on 16byes
 * (https://learn.microsoft.com/en-us/cpp/build/stack-usage?view=msvc-170)
 */
sub $8, %rsp
/* movabs pinjectlibstr, %rcx */
movabs $0, %rcx
pinjectlibstr = . - 8

/* movabs pLoadLibraryA, %rax */
movabs $0, %rax
pLoadLibraryA = . - 8

call *%rax

add $8, %rsp

/* Tail call to VirtualFree(inject_data, inject_data_end - inject_data,
 * MEM_DECOMMIT) to free this code. */
#define MEM_DECOMMIT 0x00004000

lea inject_data(%rip), %rcx
mov $inject_data_end - inject_data, %rdx
mov $MEM_DECOMMIT, %r8

jmp *pVirtualFree(%rip)
pVirtualFree:
.quad 0

inject_data_end:
