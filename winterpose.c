#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include <windows.h>
#include <psapi.h>

#include "rbtree.h"
#include "utils.h"
#include "wine_internals.h"

#define ARRSZE(X) (sizeof(X) / sizeof(*(X)))

static const char* injectlib;
static int follow_fork = 0;
static int patch_entries = 1;

static HANDLE hInjectlib;

static size_t process_count;

/* Represents a DLL loaded (but not yet patched) by the tracee */
struct proc_dll {
	struct rb_node node;
	LPVOID lpBaseOfDll;
};

static bool proc_dll_less(struct rb_node *node, const struct rb_node *parent)
{
	return rb_entry(node, struct proc_dll, node)->lpBaseOfDll <
	       rb_entry(parent, struct proc_dll, node)->lpBaseOfDll;
}

static int proc_dll_cmp(const void *key, const struct rb_node *node)
{
	const void *cur = rb_entry(node, struct proc_dll, node)->lpBaseOfDll;

	if (key > cur)
		return 1;
	if (key < cur)
		return -1;
	return  0;
}

struct hook_function {
	char *name;
	void *new_address;
};

/* Per traced process state */
struct proc {
	DWORD dwProcessId;
	HANDLE hProcess, hThread;

	/* Pointers to useful functions in tracee address space (for codegen) */
	void *pLoadLibraryA;
	void *pVirtualFree;

	/* map of dlls loaded before our library is loaded */
	struct rb_root dlls;

	/*
	 * Null-terminated array of functions in our library, that will be used
	 * as hooks. They are sorted in order to improve lookup in other
	 * libraries.
	 */
	struct hook_function *hooks;

	/* injected is true once we inject the library load APC */
	int injected;

	/* injectlib_loaded is true once our library has been loaded */
	int injectlib_loaded;

	/* Keep pointers to memory allocated in tracee, in order to free it. */
	void *injectlibstr;
	size_t injectlibstr_sz;

	struct rb_node node;
};

/* Hashtable mapping from (ProcessId, ThreadId) to proc */
static struct rb_root procs = RB_ROOT;

static bool proc_less(struct rb_node *node, const struct rb_node *parent)
{
	return rb_entry(node, struct proc, node)->dwProcessId <
	       rb_entry(parent, struct proc, node)->dwProcessId;
}

static int proc_cmp(const void *key, const struct rb_node *node)
{
	DWORD a = *(DWORD *)key;
	DWORD b = rb_entry(node, struct proc, node)->dwProcessId;

	if (a > b)
		return 1;
	if (a < b)
		return -1;
	return  0;
}

static struct proc *trace_getproc(DEBUG_EVENT *ev)
{
	struct rb_node *node = rb_find(&ev->dwProcessId, &procs, proc_cmp);
	if (!node)
		return NULL;

	return rb_entry(node, struct proc, node);
}

static void trace_rmproc(DEBUG_EVENT *ev)
{
	struct rb_node *node = rb_find(&ev->dwProcessId, &procs, proc_cmp);
	if (!node)
		errx(1, "%s: rb_find", __func__);

	rb_erase(node, &procs);

	struct proc *p = rb_entry(node, struct proc, node);

	/* We don't keep references to proc, so free here. */
	struct proc_dll *dll, *tmp;
	rbtree_postorder_for_each_entry_safe(dll, tmp, &p->dlls, node)
		free(dll);

	if (p->hooks) {
		for (struct hook_function *hook = p->hooks; hook->name; hook++)
			free(hook->name);
		free(p->hooks);
	}

	free(p);
}

static void trace_newproc(DWORD dwProcessId, HANDLE hProcess, HANDLE hThread)
{
	struct proc *p = xmalloc(sizeof(*p));

	memset(p, 0, sizeof(*p));

	p->hProcess = hProcess;
	p->hThread = hThread;
	p->dwProcessId = dwProcessId;

	rb_add(&p->node, &procs, proc_less);
}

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
	if (GetFileInformationByHandle(a, &fi_a) &&
	    !(((fi_a.nFileIndexHigh == 0) && (fi_a.nFileIndexLow == 0)) ||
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
static void WriteProcessMemoryForce(HANDLE hProcess, LPVOID lpBaseAddr,
				    LPCVOID lpBuffer, SIZE_T nSize)
{
	DWORD prot = PAGE_READWRITE;
	if (!VirtualProtectEx(hProcess, lpBaseAddr, nSize, prot, &prot))
		errw(1, "%s: VirtualProtectEx (1)", __func__);

	size_t written = 0;
	if (!WriteProcessMemory(hProcess, lpBaseAddr, lpBuffer, nSize, &written))
		errw(1, "%s: WriteProcessMemory", __func__);

	if (written != nSize)
		errx(1, "%s: WriteProcessMemory: %zu bytes written (%zu expected)",
		     __func__, written, nSize);

	if (!VirtualProtectEx(hProcess, lpBaseAddr, nSize, prot, &prot))
		errw(1, "%s: VirtualProtectEx (2)", __func__);
}

static int handle_CREATE_PROCESS_DEBUG_EVENT(DEBUG_EVENT *ev)
{
	CREATE_PROCESS_DEBUG_INFO *di = &ev->u.CreateProcessInfo;

	process_count++;

	if (follow_fork) {
		if (di->hProcess == NULL) {
			warnx("CREATE_PROCESS_DEBUG_EVENT: di->hProcess == NULL");
			return 0;
		}

		if (di->hThread == NULL) {
			warnx("CREATE_PROCESS_DEBUG_EVENT: di->hThread == NULL");
			return 0;
		}

		DWORD dwProcessId = GetProcessId(di->hProcess);
		if (!dwProcessId)
			errw(1, "GetProcessId");

		DWORD dwThreadId = GetThreadId(di->hThread);
		if (!dwThreadId)
			errw(1, "GetThreadId");

		trace_newproc(dwProcessId, di->hProcess, di->hThread);
	}

	if (!patch_entries) {
		struct proc *p = trace_getproc(ev);
		if (!p)
			errx(1, "%s: trace_getproc", __func__);

		struct proc_dll *dll = xmalloc(sizeof(*dll));

		dll->lpBaseOfDll = di->lpBaseOfImage;

		rb_add(&dll->node, &p->dlls, proc_dll_less);
	}

	CloseHandle(di->hFile);

	return 0;
}

static int handle_EXIT_PROCESS_DEBUG_EVENT(DEBUG_EVENT *ev)
{
	if (follow_fork)
		trace_rmproc(ev);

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

	nthdrs = xmalloc(to_read);

	if (!ReadProcessMemory(hProcess, lpBaseOfDll + dos.e_lfanew,
			       nthdrs, to_read, &count) || count != to_read)
		errw(1, "ReadProcessMemory(nthdrs)");

	if (nthdrs->Signature != IMAGE_NT_SIGNATURE)
		errx(1, "nthdrs->Signature != IMAGE_NT_SIGNATURE");

	return nthdrs;
}

static IMAGE_EXPORT_DIRECTORY get_export_dir(struct proc *p,
					     void *lpBaseOfDll)
{
	HANDLE hProcess = p->hProcess;

	IMAGE_NT_HEADERS *nthdrs = get_nthdrs(hProcess, lpBaseOfDll);
	IMAGE_DATA_DIRECTORY *dir_ent_export =
		&nthdrs->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT];

	IMAGE_EXPORT_DIRECTORY export_dir;
	if (!ReadProcessMemoryCheck(hProcess,
				    lpBaseOfDll + dir_ent_export->VirtualAddress,
				    &export_dir))
		errw(1, "ReadProcessMemory(export_dir)");

	free(nthdrs);

	return export_dir;
}

static int export_dir_name(HANDLE hProcess, void *lpBaseOfDll,
			   const IMAGE_EXPORT_DIRECTORY *export_dir,
			   size_t i, char **namebuf, size_t *namebuf_sz)
{
	DWORD *address_of_names = lpBaseOfDll + export_dir->AddressOfNames;

	DWORD name;
	if (!ReadProcessMemoryCheck(hProcess,
				    &address_of_names[i],
				    &name)) {
		warnw("ReadProcessMemory(name) in %s at "
		      "address_of_names[%zu]",
		      get_mapped_file_name(hProcess, lpBaseOfDll), i);
		return -1;
	}

	if (!ReadProcessMemoryStringA(hProcess,
				     lpBaseOfDll + name,
				     namebuf,
				     namebuf_sz)) {
		warnw("ReadProcessMemoryStringA in %s at offset " PRIu32,
		      get_mapped_file_name(hProcess, lpBaseOfDll), name);
		return -1;
	}

	return 0;
}

/*
 * export_dir_function Returns NULL if we are unable to find the function (e.g.
 * we were unable to access tracee address space). This conflicts with functions
 * that resolve at address NULL, but if we find such a function, it means
 * something weird is happening and we can't do anything anyways.
 */
static void *export_dir_function(HANDLE hProcess, void *lpBaseOfDll,
				 const IMAGE_EXPORT_DIRECTORY *export_dir,
				 size_t i)
{
	WORD *address_of_name_ordinals =
		lpBaseOfDll + export_dir->AddressOfNameOrdinals;
	DWORD *address_of_functions =
		lpBaseOfDll + export_dir->AddressOfFunctions;

	WORD ordinal;
	if (!ReadProcessMemoryCheck(hProcess,
				    &address_of_name_ordinals[i],
				    &ordinal)) {
		warnw("ReadProcessMemory(ordinal) in %s at "
		      "address_of_name_ordinals[%zu]",
		      get_mapped_file_name(hProcess, lpBaseOfDll), i);
		return NULL;
	}

	DWORD function;
	if (!ReadProcessMemoryCheck(hProcess,
				    &address_of_functions[ordinal],
				    &function)) {
		warnw("ReadProcessMemory(function) in %s at "
		      "address_of_functions[" PRIu16 "]",
		      get_mapped_file_name(hProcess, lpBaseOfDll), ordinal);
		return NULL;
	}

	return lpBaseOfDll + function;
}

typedef int (*iterate_functions_cb)(struct proc *p, const char *name,
				    void *address, void *data);

static void iterate_functions(struct proc *p, void *lpBaseOfDll,
			      iterate_functions_cb cb, void *data)
{
	HANDLE hProcess = p->hProcess;

	IMAGE_EXPORT_DIRECTORY export_dir = get_export_dir(p, lpBaseOfDll);

	size_t namebuf_sz = 0;
	char *namebuf = NULL;

	for (size_t i = 0; i < export_dir.NumberOfNames; i++) {
		if (export_dir_name(hProcess, lpBaseOfDll, &export_dir, i,
				    &namebuf, &namebuf_sz) < 0)
			continue;

		void *function = export_dir_function(hProcess, lpBaseOfDll,
						     &export_dir, i);
		if (!function)
			continue;

		if (cb(p, namebuf, function, data))
			break;
	}

	free(namebuf);
}

/*
 * find_function_ex looks for a function by name starting at start, allowing
 * faster lookups when searching multiple names, if they are sorted.
 */
static void *find_function_ex(struct proc *p, void *lpBaseOfDll,
			      const char *name, size_t *start)
{
	void *found = NULL;
	HANDLE hProcess = p->hProcess;

	IMAGE_EXPORT_DIRECTORY export_dir = get_export_dir(p, lpBaseOfDll);

	if (!export_dir.NumberOfNames || export_dir.NumberOfNames < *start)
		return NULL;

	if (export_dir.NumberOfNames >= INT_MAX)
		errx(1, "export_dir.NumberOfNames >= INT_MAX");

	size_t namebuf_sz = 0;
	char *namebuf = NULL;

	/*
	 * Symbols can be found with bisect, as done in wine:
	 * https://gitlab.winehq.org/wine/wine/-/blob/fe1175af410d/dlls/ntdll/loader.c#L1062
	 */
	int min = *start, max = export_dir.NumberOfNames - 1;

	while (min <= max) {
		size_t mid = (*start) = (min + max) / 2;
		if (export_dir_name(hProcess, lpBaseOfDll, &export_dir, mid,
				    &namebuf, &namebuf_sz) < 0)
			continue;

		int r = strcmp(namebuf, name);
		if (r > 0) {
			max = mid - 1;
		} else if (r < 0) {
			min = mid + 1;
		} else {
			found = export_dir_function(hProcess, lpBaseOfDll,
						    &export_dir, mid);
			break;
		}
	}
	free(namebuf);
	return found;
}

static void *find_function(struct proc *p, void *lpBaseOfDll,
			      const char *name)
{
	size_t start = 0;

	return find_function_ex(p, lpBaseOfDll, name, &start);
}

static int register_functions_cb(struct proc *p, const char *name,
				 void *address, void *data)
{
	(void) p;

	struct hook_function **phook = data;

	(*phook)->name = xstrdup(name);
	(*phook)->new_address = address;
	++*phook;

	log_debugx(" - registered(%s, %p)", name, address);

	return 0;
}

static void register_functions(struct proc *p, void *lpBaseOfDll)
{
	IMAGE_EXPORT_DIRECTORY export_dir = get_export_dir(p, lpBaseOfDll);

	p->hooks = xcalloc(export_dir.NumberOfNames + 1, sizeof(*p->hooks));

	struct hook_function *ptr = p->hooks;

	iterate_functions(p, lpBaseOfDll, register_functions_cb, &ptr);
	/*
	 * iterate_functions() iterates in alphabetical order, so p->hooks
	 * is already sorted.
	 */
}

static void apc_exec(struct proc *p, const void *code, size_t size)
{
	void *apc_cb = VirtualAllocEx(p->hProcess, NULL, size,
				      MEM_COMMIT|MEM_RESERVE, PAGE_EXECUTE_READWRITE);
	if (!apc_cb)
		errw(1, "VirtualAllocEx");

	log_debugx("apc_cb: %p", apc_cb);

	if (!WriteProcessMemory(p->hProcess, apc_cb, code, size, NULL))
		errw(1, "WriteProcessMemory");

	if (!QueueUserAPC(apc_cb, p->hThread, 0))
		errw(1, "QueueUserAPC");
}

static void do_inject(struct proc *p)
{
	extern void *pinjectlibstr;
	extern const char inject_data[];
	extern const char inject_data_end[];
	extern void *pLoadLibraryA;
	extern void *pVirtualFree;

	pLoadLibraryA = p->pLoadLibraryA;
	pVirtualFree = p->pVirtualFree;

	pinjectlibstr = VirtualAllocEx(p->hProcess, NULL, strlen(injectlib) + 1,
				       MEM_COMMIT|MEM_RESERVE, PAGE_READWRITE);
	if (!pinjectlibstr)
		errw(1, "VirtualAllocEx");

	p->injectlibstr = pinjectlibstr;
	p->injectlibstr_sz = strlen(injectlib) + 1;

	log_debugx("pinjectlibstr alloc: %p", pinjectlibstr);

	if (!WriteProcessMemory(p->hProcess,
				pinjectlibstr,
				injectlib,
				p->injectlibstr_sz,
				NULL))
		errw(1, "WriteProcessMemory");

	apc_exec(p, inject_data, inject_data_end - inject_data);
}

static int handle_UNLOAD_DLL_DEBUG_EVENT(DEBUG_EVENT *ev)
{
	UNLOAD_DLL_DEBUG_INFO *di = &ev->u.UnloadDll;

	struct proc *p = trace_getproc(ev);
	if (!p)
		errx(1, "%s: trace_getproc", __func__);

	struct rb_node *node = rb_find(di->lpBaseOfDll, &p->dlls, proc_dll_cmp);
	if (!node) {
		warnx("%s: rb_find", __func__);
		return 0;
	}

	struct proc_dll *dll = rb_entry(node, struct proc_dll, node);

	log_debugx("Unloading %p", dll->lpBaseOfDll);

	rb_erase(&dll->node, &p->dlls);

	free(dll);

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

static void patch_dll_exports(struct proc *p, void *lpBaseOfDll)
{
	size_t start = 0;
	for (struct hook_function *hook = p->hooks; hook->name; hook++) {
		void *fn = find_function_ex(p, lpBaseOfDll, hook->name, &start);
		if (!fn)
			continue;

		log_debugx(" - P(%p %p: offset: %#llx)",
			   fn, hook->new_address, fn - hook->new_address);

		patch_entry(p->hProcess, fn, hook->new_address);
	}
}

/*
 * TODO:
 * - Bind (BindImageEx) ?
 * - Delay-loaded DLLs
 * - Forwards (https://devblogs.microsoft.com/oldnewthing/20060719-24/?p=30473)
 */
static void patch_dll_imports(struct proc *p, void *lpBaseOfDll)
{
	HANDLE hProcess = p->hProcess;

	IMAGE_NT_HEADERS *nthdrs = get_nthdrs(hProcess, lpBaseOfDll);
	IMAGE_DATA_DIRECTORY dir_ent_import =
		nthdrs->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT];
	free(nthdrs);

	IMAGE_IMPORT_DESCRIPTOR *descriptors = xmalloc(dir_ent_import.Size);

	if (!ReadProcessMemory(hProcess,
			       lpBaseOfDll + dir_ent_import.VirtualAddress,
			       descriptors,
			       dir_ent_import.Size,
			       NULL))
		errw(1, "%s: ReadProcessMemory", __func__);

	char *namebuf = NULL;
	size_t namebuf_sz = 0;

	for (size_t i = 0; i < dir_ent_import.Size / sizeof(*descriptors); i++) {
		if (!descriptors[i].Characteristics)
			break;

		uint64_t *ilt = lpBaseOfDll + descriptors[i].OriginalFirstThunk;
		uint64_t *iat = lpBaseOfDll + descriptors[i].FirstThunk;

		uint64_t *end = lpBaseOfDll + dir_ent_import.VirtualAddress +
				dir_ent_import.Size;

		for (size_t j = 0; &ilt[j] < end; j++)
		{
			uint64_t entry;
			if (!ReadProcessMemoryCheck(hProcess,
						&ilt[j],
						&entry))
				errw(1, "ReadProcessMemory(ILT[%zu])", j);
			if (!entry)
				break;

			IMAGE_IMPORT_BY_NAME *import_by_name = lpBaseOfDll + entry;

			if (!ReadProcessMemoryStringA(hProcess,
						      &import_by_name->Name,
						      &namebuf, &namebuf_sz))
				errw(1, "%s: ReadProcessMemoryStringA", __func__);

			for (size_t k = 0; p->hooks[k].name; k++) {
				if (strcmp(namebuf, p->hooks[k].name))
					continue;

				WriteProcessMemoryForce(p->hProcess,
							&iat[j],
							&p->hooks[k].new_address,
							sizeof(iat[j]));
			}
		}
	}

	free(namebuf);
	free(descriptors);
}

static void patch_dll(struct proc *p, void *lpBaseOfDll)
{
	log_debugx("patching %s, lpBaseOfDll: %p\n",
		   get_mapped_file_name(p->hProcess, lpBaseOfDll),
		   lpBaseOfDll);

	if (patch_entries)
		patch_dll_exports(p, lpBaseOfDll);
	else
		patch_dll_imports(p, lpBaseOfDll);
}

static void injectlib_on_load(struct proc *p, void *lpBaseOfDll)
{
	log_debugx("Injected library loaded");
	register_functions(p, lpBaseOfDll);
	p->injectlib_loaded = 1;

	struct proc_dll *dll, *tmp;
	rbtree_postorder_for_each_entry_safe(dll, tmp, &p->dlls, node) {
		patch_dll(p, dll->lpBaseOfDll);
		free(dll);
	}
	p->dlls = RB_ROOT;

	/*
	 * It is incorrect to free injectlibstr before the APC callback has been
	 * executed.
	 * However, this would mean that our injected library has been loaded
	 * before the APC callback. We assume our library is only loaded in our
	 * APC callback.
	 */
	if (!VirtualFreeEx(p->hProcess, p->injectlibstr, p->injectlibstr_sz,
			   MEM_DECOMMIT))
		errw(1, "VirtualFreeEx");
}

static int handle_LOAD_DLL_DEBUG_EVENT(DEBUG_EVENT *ev)
{
	LOAD_DLL_DEBUG_INFO *di = &ev->u.LoadDll;

	struct proc *p = trace_getproc(ev);
	if (!p)
		errx(1, "%s: trace_getproc", __func__);

	log_debugx("load %s, lpBaseOfDll: %p",
		   get_mapped_file_name(p->hProcess, di->lpBaseOfDll),
		   di->lpBaseOfDll);

	/* TODO: Use LdrLoadDll ? */
	if (!p->pLoadLibraryA)
		p->pLoadLibraryA =
			find_function(p, di->lpBaseOfDll, "LoadLibraryA");

	if (!p->pVirtualFree)
		p->pVirtualFree =
			find_function(p, di->lpBaseOfDll, "VirtualFree");

	if (!p->injected && p->pLoadLibraryA && p->pVirtualFree) {
		log_debugx("LoadLibraryA: %p, VirtualFree: %p",
			   p->pLoadLibraryA, p->pVirtualFree);
		do_inject(p);
		p->injected = 1;
	}

	if (p->injectlib_loaded) {
		patch_dll(p, di->lpBaseOfDll);
	} else if (CompareFileHandles(hInjectlib, di->hFile)) {
		injectlib_on_load(p, di->lpBaseOfDll);
	} else {
		/*
		 * keep track of the libs that are loaded before the injected
		 * lib, in order to patch them once the injected lib is loaded.
		 */
		struct proc_dll *dll = xmalloc(sizeof(*dll));

		dll->lpBaseOfDll = di->lpBaseOfDll;

		rb_add(&dll->node, &p->dlls, proc_dll_less);
	}

	CloseHandle(di->hFile);

	return 0;
}

static void debug_loop(void)
{
	static int (*debug_handlers[])(DEBUG_EVENT *) = {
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
			if (debug_handlers[ev.dwDebugEventCode](&ev))
				return;
		} else {
			log_debugx("Unsupported debug event (%ld)",
				   ev.dwDebugEventCode);
		}

		if (!ContinueDebugEvent(ev.dwProcessId, ev.dwThreadId,
					DBG_EXCEPTION_NOT_HANDLED))
			errw(1, "ContinueDebugEvent");
	}
	errw(1, "WaitForDebugEvent");
}

static char *make_command_line(char **argvp)
{
	char *ret = calloc(1, sizeof(*ret));
	size_t bufsz = 1;

	while (*argvp) {
		bufsz += strlen(*argvp) + 1;

		ret = xrealloc(ret, bufsz);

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
		"%s [-d] [-f] [-r] [-l inject.dll] -- ./my_exe.exe my_exe_flags...\n"
		" -d\tenable debug logs\n"
		" -l\tpath to library to inject\n"
		" -f\tfollow fork\n"
		" -r\tpatch hooks in IAT.\n",
		argv0);
}

int main(int argc, char **argv)
{
	int opt;

	while ((opt = getopt(argc, argv, "dfl:r")) != -1) {
		switch (opt) {
		case 'l':
			injectlib = optarg;
			break;
		case 'd':
			log_debug_enable = 1;
			break;
		case 'f':
			follow_fork = 1;
			break;
		case 'r':
			patch_entries = 0;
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

	DWORD dwCreationFlags = DEBUG_PROCESS;
	if (!follow_fork)
		dwCreationFlags |= DEBUG_ONLY_THIS_PROCESS;

	STARTUPINFOA startupInfo = {
		.cb = sizeof(startupInfo),
	};
	PROCESS_INFORMATION pi = {};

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
			    &pi))
		errw(1, "CreateProcessA(%s, %s)", argv[optind], lpCommandLine);

	free(lpCommandLine);

	trace_newproc(pi.dwProcessId, pi.hProcess, pi.hThread);

	debug_loop();

	CloseHandle(pi.hProcess);
	CloseHandle(pi.hThread);
}
