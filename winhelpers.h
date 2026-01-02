#ifndef WINHELPERS_H
#define WINHELPERS_H

#include <windows.h>

int CompareFileHandles(HANDLE a, HANDLE b);

#define ReadProcessMemoryCheck(HProcess, LpBaseAddress, LpBuffer) \
	ReadProcessMemoryCheck_(HProcess, LpBaseAddress, LpBuffer, sizeof(*(LpBuffer)))
BOOL ReadProcessMemoryCheck_(HANDLE hProcess, LPCVOID lpBaseAddress,
			     LPVOID lpBuffer, SIZE_T nSize);

char *ReadProcessMemoryStringA(HANDLE hProcess, LPVOID addr, LPSTR *pstr,
			       SIZE_T *strsz);

void WriteProcessMemoryForce(HANDLE hProcess, LPVOID lpBaseAddr,
			     LPCVOID lpBuffer, SIZE_T nSize);

LPCWSTR GetMappedFileNameWStatic(HANDLE hProcess, LPVOID lpv);

BOOL CreateProcessWArray(LPCWSTR lpApplicationName, LPWSTR *lppCommandLine,
			 LPSECURITY_ATTRIBUTES lpProcessAttributes,
			 LPSECURITY_ATTRIBUTES lpThreadAttributes,
			 BOOL bInheritHandles, DWORD dwCreationFlags,
			 LPVOID lpEnvironment, LPCWSTR lpCurrentDirectory,
			 LPSTARTUPINFOW lpStartupInfo,
			 LPPROCESS_INFORMATION lpProcessInformation);

#endif
