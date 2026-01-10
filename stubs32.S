.code32
.data

/*
 * When building for x86-32, symbols are expected to be prefixed by an
 * underscore. This is not the case for x86-64.
 */
#if defined(__i386__)
#define CDECL(X) _##X
#else
#define CDECL(X) X
#endif

.global CDECL(jmp_abs_data32)
.global CDECL(jmp_abs_dst32)
.global CDECL(jmp_abs_data_end32)

CDECL(jmp_abs_data32):

push $0x12345678
CDECL(jmp_abs_dst32) = . - 4
ret

CDECL(jmp_abs_data_end32):


.global CDECL(inject_data32)
.global CDECL(pinjectlibstr32)
.global CDECL(pLoadLibraryW32)
.global CDECL(inject_data_end32)

CDECL(inject_data32):
push %ebp
mov %esp, %ebp

push $0x12345678
CDECL(pinjectlibstr32) = . - 4

mov $0x12345678, %eax
CDECL(pLoadLibraryW32) = . - 4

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

CDECL(inject_data_end32):
