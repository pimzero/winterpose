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
ret
inject_data_end:
