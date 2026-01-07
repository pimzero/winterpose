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
.global pLoadLibraryW
.global pVirtualFree
.global inject_data_end

inject_data:
/* movabs pinjectlibstr, %rcx */
movabs $0, %rcx
pinjectlibstr = . - 8

/* movabs pLoadLibraryW, %rax */
movabs $0, %rax
pLoadLibraryW = . - 8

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

lea inject_data(%rip), %rcx
mov $inject_data_end - inject_data, %rdx
mov $MEM_DECOMMIT, %r8

jmp *pVirtualFree(%rip)
pVirtualFree:
.quad 0

inject_data_end:
