#include "wine_internals.h"

/*
 * RtlImageRvaToSection and RtlImageRvaToVa helpers are copied from wine
 * https://gitlab.winehq.org/wine/wine/-/blob/fe1175af410d/dlls/ntdll/loader.c#L4600-4636
 */

/***********************************************************************
 *           RtlImageRvaToSection   (NTDLL.@)
 */
static PIMAGE_SECTION_HEADER WINAPI RtlImageRvaToSection(
		const IMAGE_NT_HEADERS *nt, HMODULE module, DWORD rva)
{
	(void) module;
	int i;
	const IMAGE_SECTION_HEADER *sec = IMAGE_FIRST_SECTION( nt );

	for (i = 0; i < nt->FileHeader.NumberOfSections; i++, sec++)
	{
		if ((sec->VirtualAddress <= rva) && (sec->VirtualAddress + sec->SizeOfRawData > rva))
			return (PIMAGE_SECTION_HEADER)sec;
	}
	return NULL;
}

/***********************************************************************
 *           RtlImageRvaToVa   (NTDLL.@)
 */
PVOID WINAPI RtlImageRvaToVa(const IMAGE_NT_HEADERS *nt, HMODULE module,
				    DWORD rva, IMAGE_SECTION_HEADER **section )
{
	IMAGE_SECTION_HEADER *sec;

	if (section && *section)  /* try this section first */
	{
		sec = *section;
		if ((sec->VirtualAddress <= rva) && (sec->VirtualAddress + sec->SizeOfRawData > rva))
			goto found;
	}
	if (!(sec = RtlImageRvaToSection( nt, module, rva ))) return NULL;
found:
	if (section) *section = sec;
	return (char *)module + sec->PointerToRawData + (rva - sec->VirtualAddress);
}
