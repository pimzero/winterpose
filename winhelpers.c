#include <assert.h>
#include <string.h>
#include <stdio.h>

#include <windows.h>
#include <psapi.h>

#include "utils.h"
#include "winhelpers.h"

static int compare_files_contents(HANDLE a, HANDLE b)
{
	HANDLE map_a = CreateFileMappingA(a,
					  NULL /* lpSecurityAttributes */,
					  PAGE_READONLY,
					  0 /* dwMaximumSizeHigh */,
					  0 /* dwMaximumSizeLow */,
					  NULL /* lpName */);
	if (!map_a)
		errw(1, "CreateFileMappingA(a)");

	HANDLE map_b = CreateFileMappingA(b,
					  NULL /* lpSecurityAttributes */,
					  PAGE_READONLY,
					  0 /* dwMaximumSizeHigh */,
					  0 /* dwMaximumSizeLow */,
					  NULL /* lpName */);
	if (!map_b)
		errw(1, "CreateFileMappingA(b)");

	void *ptr_a = MapViewOfFile(map_a, FILE_MAP_READ, 0, 0, 0);
	if (!ptr_a)
		errw(1, "MapViewOfFile(a)");

	void *ptr_b = MapViewOfFile(map_b, FILE_MAP_READ, 0, 0, 0);
	if (!ptr_b)
		errw(1, "MapViewOfFile(b)");

	MEMORY_BASIC_INFORMATION mbi_a, mbi_b;
	if (!VirtualQuery(ptr_a, &mbi_a, sizeof(mbi_a)))
		errw(1, "VirtualQuery(a)");

	if (!VirtualQuery(ptr_b, &mbi_b, sizeof(mbi_b)))
		errw(1, "VirtualQuery(b)");

	int ret = -1;
	if (mbi_a.RegionSize == mbi_b.RegionSize)
		ret = memcmp(ptr_a, ptr_b, mbi_a.RegionSize);

	if (!UnmapViewOfFile(ptr_b))
		errw(1, "UnmapViewOfFile(b)");

	if (!UnmapViewOfFile(ptr_a))
		errw(1, "UnmapViewOfFile(a)");

	if (!CloseHandle(map_b))
		errw(1, "CloseHandle(b)");

	if (!CloseHandle(map_a))
		errw(1, "CloseHandle(a)");

	return ret;
}

int CompareFileHandles(HANDLE a, HANDLE b)
{
	/* https://devblogs.microsoft.com/oldnewthing/20220128-00/?p=106201 */
	FILE_ID_INFO file_id_info_a, file_id_info_b;
	if (GetFileInformationByHandleEx(a,
					 FileIdInfo,
					 &file_id_info_a,
					 sizeof(file_id_info_a))) {
		if (!GetFileInformationByHandleEx(b,
						  FileIdInfo,
						  &file_id_info_b,
						  sizeof(file_id_info_b)))
			return 0;

		return !memcmp(&file_id_info_a, &file_id_info_b, sizeof(file_id_info_a));
	}
	log_debugw("GetFileInformationByHandleEx");

	BY_HANDLE_FILE_INFORMATION fi_a, fi_b;
	if (GetFileInformationByHandle(a, &fi_a) &&
	    !(((fi_a.nFileIndexHigh == 0) && (fi_a.nFileIndexLow == 0)) ||
	      ((fi_a.nFileIndexHigh == ~0u) && (fi_a.nFileIndexLow == ~0u)))) {

		if (!GetFileInformationByHandle(b, &fi_b))
			return 0;

		return (fi_a.nFileIndexHigh == fi_b.nFileIndexHigh) &&
		       (fi_b.nFileIndexLow == fi_a.nFileIndexLow);
	}
	log_debugw("GetFileInformationByHandle");

	/*
	 * Some filesystems cause GetFileInformationByHandle{,Ex} to fail (e.g.
	 * virtiofs). Fallback to comparing the files. This is probably not the
	 * most "correct" solution, but it is better than not working.
	 */
	return !compare_files_contents(a, b);
}

BOOL ReadProcessMemoryCheck_(HANDLE hProcess, LPCVOID lpBaseAddress,
			     LPVOID lpBuffer, SIZE_T nSize)
{
	SIZE_T count;
	BOOL ret = ReadProcessMemory(hProcess, lpBaseAddress, lpBuffer, nSize,
				     &count);

	return ret && (count == nSize);
}

/*
 * Read a char string from the remote process, and allocate it in the local
 * address space.
 *
 * If pstr and strsz are non-NULL, they are used for the allocation, and may be
 * realloc.
 *
 * Returns the allocated string.
 */
char *ReadProcessMemoryStringA(HANDLE hProcess, LPVOID addr, LPSTR *pstr,
			       SIZE_T *strsz)
{
	const SIZE_T SZ_INCREMENTS = 8;
	SIZE_T count;
	SIZE_T sz = strsz ? *strsz : 0;
	char *buf = pstr ? *pstr : NULL;
	SIZE_T pos = 0;

	int has_nul = 0;
	do {
		assert(sz >= pos);

		SIZE_T to_read = sz - pos;

		if (to_read < SZ_INCREMENTS) {
			to_read = SZ_INCREMENTS;
			assert(pos + to_read < SIZE_MAX);
			buf = xrealloc(buf, pos + to_read);

			sz = pos + to_read;
		}

		if (!ReadProcessMemory(hProcess,
				       addr + pos,
				       buf + pos,
				       to_read,
				       &count)) {
			warnw("ReadProcessMemory(String)");
			break;
		}

		has_nul = memchr(buf + pos, 0, count) != NULL;

		pos += count;
	} while (!has_nul);

	if (!has_nul) {
		free(buf);
		buf = NULL;
	}

	if (strsz)
		*strsz = sz;

	if (pstr)
		*pstr = buf;

	return buf;
}

/*
 * Exactly as WriteProcessMemory, but:
 *  - Sets page permissions as writable before writting (and restore them after)
 *  - Dies if an error happen.
 *  - Do not output lpNumberOfBytesWritten, but dies if it differs from nSize.
 */
void WriteProcessMemoryForce(HANDLE hProcess, LPVOID lpBaseAddr,
			     LPCVOID lpBuffer, SIZE_T nSize)
{
	DWORD prot = PAGE_READWRITE;
	if (!VirtualProtectEx(hProcess, lpBaseAddr, nSize, prot, &prot))
		errw(1, "%s: VirtualProtectEx (1)", __func__);

	SIZE_T written = 0;
	if (!WriteProcessMemory(hProcess, lpBaseAddr, lpBuffer, nSize, &written))
		errw(1, "%s: WriteProcessMemory", __func__);

	if (written != nSize)
		errx(1, "%s: WriteProcessMemory: %" PRIu(SIZE_T) " bytes "
		     "written (%" PRIu(SIZE_T) " expected)",
		     __func__, written, nSize);

	if (!VirtualProtectEx(hProcess, lpBaseAddr, nSize, prot, &prot))
		errw(1, "%s: VirtualProtectEx (2)", __func__);
}

LPCWSTR GetMappedFileNameWStatic(HANDLE hProcess, LPVOID lpv)
{
	static wchar_t fname[MAX_PATH];

	if (!GetMappedFileNameW(hProcess, lpv, fname, ARRSZE(fname))) {
		warnw("GetMappedFileNameW");
		wcscpy(fname, L"???");
	}

	return fname;
}

static size_t escape_arg(const wchar_t *arg, wchar_t *out)
{
	if (wcspbrk(arg, L" \t\n\v\"") || arg[0] == L'\0') {
		wchar_t *p = out;

		if (out)
			*p = L'"';
		p++;
		while (*arg) {
			if (*arg == L'\\' || *arg == L'"') {
				if (out)
					*p = L'\\';
				p++;
			}
			if (out)
				*p = *arg;
			p++;

			arg++;
		}

		if (out)
			*p = L'"';
		p++;

		return p - out;
	} else {
		size_t len = wcslen(arg);

		if (out)
			memcpy(out, arg, len * sizeof(*out));

		return len;
	}
}

/*
 * This function is identical to CreateProcessW, except for the lppCommandLine,
 * which takes a null-terminated array of string.
 */
BOOL CreateProcessWArray(LPCWSTR lpApplicationName, LPWSTR *lppCommandLine,
			 LPSECURITY_ATTRIBUTES lpProcessAttributes,
			 LPSECURITY_ATTRIBUTES lpThreadAttributes,
			 BOOL bInheritHandles, DWORD dwCreationFlags,
			 LPVOID lpEnvironment, LPCWSTR lpCurrentDirectory,
			 LPSTARTUPINFOW lpStartupInfo,
			 LPPROCESS_INFORMATION lpProcessInformation)
{
	/*
	 * https://learn.microsoft.com/en-us/archive/blogs/twistylittlepassagesallalike/everyone-quotes-command-line-arguments-the-wrong-way
	 * https://devblogs.microsoft.com/oldnewthing/20100917-00/?p=12833
	 */

	size_t size = 0;

	for (size_t i = 0; lppCommandLine[i]; i++)
		size += escape_arg(lppCommandLine[i], NULL) + 1;

	LPWSTR lpCommandLine = xmalloc((size + 1) * sizeof(*lpCommandLine));
	LPWSTR ptr = lpCommandLine;

	for (size_t i = 0; lppCommandLine[i]; i++) {
		if (i)
			*(ptr++) = L' ';

		ptr += escape_arg(lppCommandLine[i], ptr);
		*ptr = L'\0';
	}

	BOOL ret = CreateProcessW(lpApplicationName, lpCommandLine,
				  lpProcessAttributes, lpThreadAttributes,
				  bInheritHandles, dwCreationFlags,
				  lpEnvironment, lpCurrentDirectory,
				  lpStartupInfo, lpProcessInformation);

	free(lpCommandLine);

	return ret;
}
