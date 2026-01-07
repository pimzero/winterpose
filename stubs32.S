.code32
.data

.global _jmp_abs_data
.global _jmp_abs_dst
.global _jmp_abs_data_end

_jmp_abs_data:

push $0x12345678
_jmp_abs_dst = . - 4
ret

_jmp_abs_data_end:


.global _inject_data
.global _pinjectlibstr
.global _pLoadLibraryW
.global _inject_data_end

_inject_data:

push %ebp
mov %esp, %ebp

push $0x12345678
_pinjectlibstr = . - 4

mov $0x12345678, %eax
_pLoadLibraryW = . - 4

call *%eax

leave

/*
 * QueueUserAPC callback uses the __stdcall calling conveniton
 * (https://learn.microsoft.com/en-us/cpp/cpp/stdcall?view=msvc-170)
 * where the callee is responsible for cleaning the stack on x86-32.
 *
 * From winbase.h:
 * > WINBASEAPI DWORD WINAPI QueueUserAPC(PAPCFUNC,HANDLE,ULONG_PTR); 
 * and
 * > typedef void (CALLBACK *PAPCFUNC)(ULONG_PTR);
 *
 * sizeof(ULONG_PTR) == 4, so let's pop 4 additional bytes.
 */
ret $4

_inject_data_end:
