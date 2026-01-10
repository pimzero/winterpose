.data

.global jmp_abs_data64
.global jmp_abs_dst64
.global jmp_abs_data_end64

jmp_abs_data64:
jmp *jmp_abs_dst64(%rip)
jmp_abs_dst64:
.quad 0
jmp_abs_data_end64:


.global inject_data64
.global pinjectlibstr64
.global pLoadLibraryW64
.global pVirtualFree64
.global inject_data_end64

inject_data64:
/* movabs pinjectlibstr, %rcx */
movabs $0, %rcx
pinjectlibstr64 = . - 8

/* movabs pLoadLibraryW, %rax */
movabs $0, %rax
pLoadLibraryW64 = . - 8

/*
 * Align stack on 16byes + Home area
 * (https://learn.microsoft.com/en-us/cpp/build/stack-usage?view=msvc-170)
 */
sub $0x28, %rsp

call *%rax

add $0x28, %rsp

/*
 * Tail call to VirtualFree(inject_data, inject_data_end - inject_data,
 * MEM_DECOMMIT) to free this code.
 */

#define MEM_DECOMMIT 0x00004000

lea inject_data64(%rip), %rcx
mov $inject_data_end64 - inject_data64, %rdx
mov $MEM_DECOMMIT, %r8

jmp *pVirtualFree64(%rip)
pVirtualFree64:
.quad 0

inject_data_end64:
