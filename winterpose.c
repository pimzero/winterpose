#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include <windows.h>
#include <psapi.h>

#include "utils.h"
#include "wine_internals.h"

#define ARRSZE(X) (sizeof(X) / sizeof(*(X)))

static const char* injectlib;
static HANDLE hInjectlib;

static size_t process_count;

static int CompareFileHandles(HANDLE a, HANDLE b)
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
	if (GetFileInformationByHandle(a, &fi_a) && !(
				((fi_a.nFileIndexHigh == 0) && (fi_a.nFileIndexLow == 0)) ||
				((fi_a.nFileIndexHigh == ~0u) && (fi_a.nFileIndexLow == ~0u)))) {

		if (!GetFileInformationByHandle(b, &fi_b))
			return 0;

		return (fi_a.nFileIndexHigh == fi_b.nFileIndexHigh) &&
		       (fi_b.nFileIndexLow == fi_a.nFileIndexLow);

	}
	log_debugw("GetFileInformationByHandle");

	/* CompareObjectHandles(di->hFile, hInjectlib)); */

	errx(1, "CompareFileHandles");
}

static char *get_mapped_file_name(HANDLE hProcess, LPVOID lpv)
{
	static char fname[MAX_PATH];

	if (!GetMappedFileNameA(hProcess, lpv, fname, sizeof(fname)))
		errw(1, "GetMappedFileNameA");

	return fname;
}

#define ReadProcessMemoryCheck(HProcess, LpBaseAddress, LpBuffer) \
	ReadProcessMemoryCheck_(HProcess, LpBaseAddress, LpBuffer, sizeof(*(LpBuffer)))
static BOOL ReadProcessMemoryCheck_(HANDLE hProcess, LPCVOID lpBaseAddress,
				    LPVOID lpBuffer, SIZE_T nSize)
{
	size_t count;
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
static char *ReadProcessMemoryStringA(HANDLE hProcess, void *addr, char **pstr,
				      size_t *strsz)
{
	const size_t SZ_INCREMENTS = 8;
	size_t count;
	size_t sz = strsz ? *strsz : 0;
	char *buf = pstr ? *pstr : NULL;
	size_t pos = 0;

	int has_nul = 0;
	do {
		size_t to_read = sz - pos;

		if (to_read < SZ_INCREMENTS) {
			to_read = SZ_INCREMENTS;
			buf = realloc(buf, pos + to_read);
			if (!buf)
				err(1, "realloc");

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

static int handle_CREATE_PROCESS_DEBUG_EVENT(PROCESS_INFORMATION *pi, DEBUG_EVENT *ev)
{
	(void) pi;
	(void) ev;

	process_count++;

	return 0;
}

static int handle_EXIT_PROCESS_DEBUG_EVENT(PROCESS_INFORMATION *pi, DEBUG_EVENT *ev)
{
	(void) pi;
	(void) ev;

	if (--process_count == 0)
		return 1;

	return 0;
}

static IMAGE_NT_HEADERS *get_nthdrs(HANDLE hProcess, void *lpBaseOfDll)
{
	size_t count;
	IMAGE_DOS_HEADER dos;
	if (!ReadProcessMemoryCheck(hProcess, lpBaseOfDll, &dos))
		errw(1, "ReadProcessMemory(dos)", lpBaseOfDll);

	if (dos.e_magic != IMAGE_DOS_SIGNATURE)
		errx(1, "dos.e_magic != IMAGE_DOS_SIGNATURE");

	IMAGE_NT_HEADERS nthdr;
	if (!ReadProcessMemoryCheck(hProcess, lpBaseOfDll + dos.e_lfanew, &nthdr))
		errw(1, "ReadProcessMemory(nthdr)");

	IMAGE_NT_HEADERS *nthdrs;

	size_t to_read = sizeof(*nthdrs) + nthdr.FileHeader.NumberOfSections * sizeof(IMAGE_SECTION_HEADER);

	nthdrs = malloc(to_read);
	if (!nthdrs)
		err(1, "malloc");

	if (!ReadProcessMemory(hProcess, lpBaseOfDll + dos.e_lfanew,
			       nthdrs, to_read, &count) || count != to_read)
		errw(1, "ReadProcessMemory(nthdrs)");

	if (nthdrs->Signature != IMAGE_NT_SIGNATURE)
		errx(1, "nthdrs->Signature != IMAGE_NT_SIGNATURE");

	return nthdrs;
}

typedef int (*iterate_functions_cb)(HANDLE hProcess, const char *name,
				    void *address, void *data);

static void iterate_functions(HANDLE hProcess, void *lpBaseOfDll,
			      iterate_functions_cb cb, void *data)
{
	IMAGE_NT_HEADERS *nthdrs = get_nthdrs(hProcess, lpBaseOfDll);
	IMAGE_DATA_DIRECTORY *dir_ent_export =
		&nthdrs->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT];

	IMAGE_EXPORT_DIRECTORY export_dir;
	if (!ReadProcessMemoryCheck(hProcess,
				    lpBaseOfDll + dir_ent_export->VirtualAddress,
				    &export_dir))
		errw(1, "ReadProcessMemory(export_dir)");

	void *names = RtlImageRvaToVa(nthdrs, lpBaseOfDll,
				      export_dir.AddressOfNames, NULL);
	if (!names)
		goto exit_nthdrs;

	size_t namebuf_sz = 0;
	char *namebuf = NULL;

	/* Pointers in tracee address space */
	DWORD *address_of_names         = lpBaseOfDll + export_dir.AddressOfNames;
	WORD  *address_of_name_ordinals = lpBaseOfDll + export_dir.AddressOfNameOrdinals;
	DWORD *address_of_functions     = lpBaseOfDll + export_dir.AddressOfFunctions;

	for (size_t i = 0; i < export_dir.NumberOfFunctions; i++) {
		DWORD name;
		if (!ReadProcessMemoryCheck(hProcess,
					    &address_of_names[i],
					    &name)) {
			warnw("ReadProcessMemory(name) in %s at "
			      "address_of_names[%zu]",
			      get_mapped_file_name(hProcess, lpBaseOfDll), i);
			continue;
		}

		if (!ReadProcessMemoryStringA(hProcess,
					     lpBaseOfDll + name,
					     &namebuf,
					     &namebuf_sz)) {
			warnw("ReadProcessMemoryStringA in %s at offset " PRIu32,
			      get_mapped_file_name(hProcess, lpBaseOfDll), name);
			continue;
		}

		WORD ordinal;
		if (!ReadProcessMemoryCheck(hProcess,
					    &address_of_name_ordinals[i],
					    &ordinal)) {
			warnw("ReadProcessMemory(ordinal) in %s at "
			      "address_of_name_ordinals[%zu]",
			      get_mapped_file_name(hProcess, lpBaseOfDll), i);
			continue;
		}

		DWORD function;
		if (!ReadProcessMemoryCheck(hProcess,
					    &address_of_functions[ordinal],
					    &function)) {
			warnw("ReadProcessMemory(function) in %s at "
			      "address_of_functions[" PRIu16 "]",
			      get_mapped_file_name(hProcess, lpBaseOfDll), ordinal);
			continue;
		}

		if (cb(hProcess, namebuf, lpBaseOfDll + function, data))
			break;
	}

	free(namebuf);
exit_nthdrs:
	free(nthdrs);
}

struct find_function_cb {
	const char *name;
	void *address;
};

static int find_function_cb(HANDLE hProcess, const char *name, void *address,
			    void *data)
{
	(void) hProcess;

	struct find_function_cb *d = data;

	if (!strcmp(name, d->name)) {
		d->address = address;

		return 1;
	}

	return 0;
}

static void *find_function(HANDLE hProcess, void *lpBaseOfDll, const char *name)
{
	struct find_function_cb data = {
		.name = name,
	};

	/*
	 * TODO: Symbols can be found with bisect, as done in wine:
	 * https://gitlab.winehq.org/wine/wine/-/blob/fe1175af410d/dlls/ntdll/loader.c#L1062
	 */
	iterate_functions(hProcess, lpBaseOfDll, find_function_cb, &data);

	return data.address;
}

static struct hooked_function {
	const char *name;
	void *new_address;
} *hooked_functions = NULL;
static size_t hooked_functions_sz;

static int register_functions_cb(HANDLE hProcess, const char *name,
				 void *address, void *data)
{
	(void) hProcess;
	(void) data;

	hooked_functions = realloc(hooked_functions,
				   (hooked_functions_sz + 1) * sizeof(*hooked_functions));
	if (!hooked_functions)
		err(1, "realloc");

	hooked_functions[hooked_functions_sz].name = strdup(name);
	hooked_functions[hooked_functions_sz].new_address = address;

	hooked_functions_sz++;

	log_debugx(" - registered(%s, %p)", name, address);

	return 0;
}

static void register_functions(HANDLE hProcess, void *lpBaseOfDll)
{
	iterate_functions(hProcess, lpBaseOfDll, register_functions_cb, NULL);
}

static void apc_exec(HANDLE hProcess, HANDLE hThread, const void *code,
		     size_t size)
{
	/* TODO: How/when to free(alloc) ? */
	void *alloc = VirtualAllocEx(hProcess, NULL, size,
				     MEM_COMMIT|MEM_RESERVE, PAGE_EXECUTE_READWRITE);
	if (!alloc)
		errw(1, "VirtualAllocEx");

	log_debugx("apc alloc: %p", alloc);

	if (!WriteProcessMemory(hProcess,
				alloc,
				code,
				size,
				NULL))
		errw(1, "WriteProcessMemory");

	if (!QueueUserAPC(alloc, hThread, 0))
		errw(1, "QueueUserAPC");
}

static void do_inject(HANDLE *hProcess, HANDLE hThread)
{
	extern void *pinjectlibstr;
	extern const char inject_data[];
	extern const char inject_data_end[];

	/* TODO: How/when to free(pinjectlibstr) ? */
	pinjectlibstr = VirtualAllocEx(hProcess, NULL, strlen(injectlib) + 1,
				       MEM_COMMIT|MEM_RESERVE, PAGE_READWRITE);
	if (!pinjectlibstr)
		errw(1, "VirtualAllocEx");

	log_debugx("pinjectlibstr alloc: %p", pinjectlibstr);

	if (!WriteProcessMemory(hProcess,
				pinjectlibstr,
				injectlib,
				strlen(injectlib) + 1,
				NULL))
		errw(1, "WriteProcessMemory");

	apc_exec(hProcess, hThread, inject_data, inject_data_end - inject_data);
}

static struct {
	LPVOID lpBaseOfDll;
} *dlls;
static size_t dlls_sz;

static int handle_UNLOAD_DLL_DEBUG_EVENT(PROCESS_INFORMATION *pi, DEBUG_EVENT *ev)
{
	(void) pi;

	UNLOAD_DLL_DEBUG_INFO *di = &ev->u.UnloadDll;

	if (dlls) {
		for (size_t i = 0; i < dlls_sz; i++) {
			if (dlls[i].lpBaseOfDll == di->lpBaseOfDll) {
				dlls_sz--;

				log_debugx("Unloading %p", dlls[i].lpBaseOfDll);

				memmove(&dlls[i], &dlls[dlls_sz], sizeof(dlls[0]));
			}
		}
	}

	return 0;
}

static void patch_entry(HANDLE hProcess, void *oldaddr, void *newaddr)
{
	extern void *jmp_abs_dst;
	extern const char jmp_abs_data[];
	extern const char jmp_abs_data_end[];

	jmp_abs_dst = newaddr;

	if (!WriteProcessMemory(hProcess,
				oldaddr,
				jmp_abs_data,
				jmp_abs_data_end - jmp_abs_data,
				NULL))
		errw(1, "WriteProcessMemory");
}

static void patch_dll(HANDLE hProcess, void *lpBaseOfDll)
{
	log_debugx("patching %s, lpBaseOfDll: %p",
		   get_mapped_file_name(hProcess, lpBaseOfDll),
		   lpBaseOfDll);
	for (size_t i = 0; i < hooked_functions_sz; i++) {
		void *fn = find_function(hProcess,
					 lpBaseOfDll,
					 hooked_functions[i].name);
		if (!fn)
			continue;

		log_debugx(" - P(%p %p: offset: %#llx)",
			   fn,
			   hooked_functions[i].new_address,
			   fn - hooked_functions[i].new_address);

		patch_entry(hProcess, fn, hooked_functions[i].new_address);
	}
}

static int handle_LOAD_DLL_DEBUG_EVENT(PROCESS_INFORMATION *pi, DEBUG_EVENT *ev)
{
	LOAD_DLL_DEBUG_INFO *di = &ev->u.LoadDll;

	log_debugx("load %s, lpBaseOfDll: %p",
		   get_mapped_file_name(pi->hProcess, di->lpBaseOfDll),
		   di->lpBaseOfDll);

	/* TODO: Use LdrLoadDll ? */
	extern void *pLoadLibraryA;
	if (!pLoadLibraryA) {
		pLoadLibraryA = find_function(pi->hProcess,
					      di->lpBaseOfDll,
					      "LoadLibraryA");
		if (pLoadLibraryA) {
			log_debugx("pLoadLibraryA: %p", pLoadLibraryA);
			do_inject(pi->hProcess, pi->hThread);
		}
	}

	static int injectlib_loaded = 0;
	if (injectlib_loaded) {
		patch_dll(pi->hProcess, di->lpBaseOfDll);
	} else if (CompareFileHandles(hInjectlib, di->hFile)) {
		log_debugx("Injected library loaded");
		register_functions(pi->hProcess, di->lpBaseOfDll);
		injectlib_loaded = 1;

		for (size_t i = 0; i < dlls_sz; i++)
			patch_dll(pi->hProcess, dlls[i].lpBaseOfDll);

		free(dlls);
		dlls_sz = 0;
	} else {
		/*
		 * keep track of the libs that are loaded before the injected
		 * lib, in order to patch them once the injected lib is loaded.
		 */
		dlls = realloc(dlls, (dlls_sz + 1) * sizeof(*dlls));
		if (!dlls)
			err(1, "realloc");

		dlls[dlls_sz].lpBaseOfDll = di->lpBaseOfDll;

		dlls_sz++;
	}

	CloseHandle(di->hFile);

	return 0;
}

static void debug_loop(PROCESS_INFORMATION *pi)
{
	static int (*debug_handlers[])(PROCESS_INFORMATION *, DEBUG_EVENT *) = {
#define X(Name) [Name] = handle_##Name
		X(LOAD_DLL_DEBUG_EVENT),
		X(UNLOAD_DLL_DEBUG_EVENT),
		X(CREATE_PROCESS_DEBUG_EVENT),
		X(EXIT_PROCESS_DEBUG_EVENT),
#undef X
	};

	DEBUG_EVENT ev;
	while (WaitForDebugEvent(&ev, INFINITE)) {
		if (ev.dwDebugEventCode < ARRSZE(debug_handlers) &&
		    debug_handlers[ev.dwDebugEventCode]) {
			if (debug_handlers[ev.dwDebugEventCode](pi, &ev))
				goto exit;
		} else {
			log_debugx("Unsupported debug event (%ld)",
				   ev.dwDebugEventCode);
		}

		if (!ContinueDebugEvent(ev.dwProcessId, ev.dwThreadId, DBG_CONTINUE))
			errw(1, "ContinueDebugEvent");
	}
	errw(1, "WaitForDebugEvent");
exit:
	;
}

static char *make_command_line(char **argvp)
{
	char *ret = calloc(1, sizeof(*ret));
	size_t bufsz = 1;

	while (*argvp) {
		bufsz += strlen(*argvp) + 1;

		ret = realloc(ret, bufsz);
		if (!ret)
			err(1, "realloc");

		strcat(ret, *argvp);
		strcat(ret, " ");

		argvp++;
	}

	return ret;
}

static void help(const char *argv0)
{
	fprintf(stderr,
		"Usage:\n"
		"%s [-d] [-l inject.dll] -- ./my_exe.exe my_exe_flags...\n"
		" -d\tenable debug logs\n"
		" -l\tpath to library to inject\n",
		argv0);
}

int main(int argc, char **argv)
{
	int opt;

	while ((opt = getopt(argc, argv, "dl:")) != -1) {
		switch (opt) {
		case 'l':
			injectlib = optarg;
			break;
		case 'd':
			log_debug_enable = 1;
			break;
		default:
			help(argv[0]);
			exit(1);
		}
	}

	if (!injectlib)
		errx(1, "missing -l flag");

	hInjectlib = CreateFileA(injectlib,
				 GENERIC_READ,
				 FILE_SHARE_READ,
				 NULL /* lpSecurityAttributes */,
				 OPEN_EXISTING,
				 FILE_ATTRIBUTE_NORMAL,
				 NULL /* hTemplateFile */);
	if (hInjectlib == INVALID_HANDLE_VALUE)
		errw(1, "CreateFileA(%s)", injectlib);

	DWORD dwCreationFlags = DEBUG_ONLY_THIS_PROCESS /*|DEBUG_PROCESS*/;
	STARTUPINFOA startupInfo = {
		.cb = sizeof(startupInfo),
	};
	PROCESS_INFORMATION processInformation = {};

	char *lpCommandLine = make_command_line(&argv[optind]);

	if (!CreateProcessA(argv[optind]	/* lpApplicationName */,
			    lpCommandLine,
			    NULL		/* lpProcessAttributes */,
			    NULL		/* lpThreadAttributes */,
			    TRUE		/* bInheritHandles */,
			    dwCreationFlags,
			    NULL		/* lpEnvironment */,
			    NULL		/* lpCurrentDirectory */,
			    &startupInfo,
			    &processInformation))
		errw(1, "CreateProcessA(%s, %s)", argv[optind], lpCommandLine);

	free(lpCommandLine);

	debug_loop(&processInformation);

	CloseHandle(processInformation.hProcess);
	CloseHandle(processInformation.hThread);
}
