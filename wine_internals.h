#ifndef WINE_INTERNALS_H
#define WINE_INTERNALS_H

#include <windows.h>

PVOID WINAPI RtlImageRvaToVa(const IMAGE_NT_HEADERS *, HMODULE, DWORD,
			     IMAGE_SECTION_HEADER **);

#endif
