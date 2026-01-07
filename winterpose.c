#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <windows.h>

#include "rbtree.h"
#include "utils.h"
#include "winhelpers.h"

static const wchar_t* injectlib;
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
	void *pLoadLibraryW;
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

	if (!CloseHandle(p->hThread))
			warnw("%s: CloseHandle(hThread: %p)", __func__,
			      p->hThread);

	if (!CloseHandle(p->hProcess))
			warnw("%s: CloseHandle(hProcess: %p)", __func__,
			      p->hProcess);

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

static int trace_newproc(DWORD dwProcessId, HANDLE hProcess, HANDLE hThread)
{
	struct proc *p = xmalloc(sizeof(*p));

	memset(p, 0, sizeof(*p));

	p->hProcess = hProcess;
	p->hThread = hThread;
	p->dwProcessId = dwProcessId;

	rb_add(&p->node, &procs, proc_less);

	return 0;
}

static DWORD handle_CREATE_PROCESS_DEBUG_EVENT(DEBUG_EVENT *ev)
{
	CREATE_PROCESS_DEBUG_INFO *di = &ev->u.CreateProcessInfo;

	process_count++;

	if (di->hProcess == NULL) {
		warnx("CREATE_PROCESS_DEBUG_EVENT: di->hProcess == NULL");
		return DBG_CONTINUE;
	}

	if (di->hThread == NULL) {
		warnx("CREATE_PROCESS_DEBUG_EVENT: di->hThread == NULL");
		return DBG_CONTINUE;
	}

	DWORD dwProcessId = GetProcessId(di->hProcess);
	if (!dwProcessId)
		errw(1, "GetProcessId");

	if (trace_newproc(dwProcessId, di->hProcess, di->hThread) < 0) {
		warnx("Process %lu already registerd", dwProcessId);
		if (!CloseHandle(di->hProcess))
			warnw("%s: CloseHandle(hProcess: %p)", __func__,
			      di->hProcess);
		if (!CloseHandle(di->hThread))
			warnw("%s: CloseHandle(hThread: %p)", __func__,
			      di->hThread);
	}

	if (!patch_entries) {
		struct proc *p = trace_getproc(ev);
		if (!p)
			errx(1, "%s: trace_getproc", __func__);

		struct proc_dll *dll = xmalloc(sizeof(*dll));

		dll->lpBaseOfDll = di->lpBaseOfImage;

		rb_add(&dll->node, &p->dlls, proc_dll_less);
	}

	if (!CloseHandle(di->hFile))
		warnw("%s: CloseHandle(hFile: %p)", __func__, di->hFile);

	return DBG_CONTINUE;
}

static DWORD handle_CREATE_THREAD_DEBUG_EVENT(DEBUG_EVENT *ev)
{
	CREATE_THREAD_DEBUG_INFO *di = &ev->u.CreateThread;

	if (!CloseHandle(di->hThread))
		warnw("%s: CloseHandle(%p)", __func__, di->hThread);

	return DBG_CONTINUE;
}

static DWORD handle_EXIT_PROCESS_DEBUG_EVENT(DEBUG_EVENT *ev)
{
	trace_rmproc(ev);

	if (--process_count == 0)
		return 0;

	return DBG_CONTINUE;
}

static IMAGE_NT_HEADERS *get_nthdrs(HANDLE hProcess, void *lpBaseOfDll)
{
	SIZE_T count;
	IMAGE_DOS_HEADER dos;
	if (!ReadProcessMemoryCheck(hProcess, lpBaseOfDll, &dos))
		errw(1, "ReadProcessMemory(dos)");

	if (dos.e_magic != IMAGE_DOS_SIGNATURE)
		errx(1, "dos.e_magic != IMAGE_DOS_SIGNATURE");

	IMAGE_NT_HEADERS nthdr;
	if (!ReadProcessMemoryCheck(hProcess, lpBaseOfDll + dos.e_lfanew, &nthdr))
		errw(1, "ReadProcessMemory(nthdr)");

	IMAGE_NT_HEADERS *nthdrs;

	SIZE_T to_read = sizeof(*nthdrs) + nthdr.FileHeader.NumberOfSections * sizeof(IMAGE_SECTION_HEADER);

	nthdrs = xmalloc(to_read);

	if (!ReadProcessMemory(hProcess, lpBaseOfDll + dos.e_lfanew,
			       nthdrs, to_read, &count) || count != to_read)
		errw(1, "ReadProcessMemory(nthdrs)");

	if (nthdrs->Signature != IMAGE_NT_SIGNATURE)
		errx(1, "nthdrs->Signature != IMAGE_NT_SIGNATURE");

	return nthdrs;
}

static IMAGE_EXPORT_DIRECTORY get_export_dir(struct proc *p, void *lpBaseOfDll)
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
			   size_t i, char **namebuf, SIZE_T *namebuf_sz)
{
	DWORD *address_of_names = lpBaseOfDll + export_dir->AddressOfNames;

	DWORD name;
	if (!ReadProcessMemoryCheck(hProcess,
				    &address_of_names[i],
				    &name)) {
		warnw("ReadProcessMemory(name) in %ls at "
		      "address_of_names[%" PRIu(size_t) "]",
		      GetMappedFileNameWStatic(hProcess, lpBaseOfDll), i);
		return -1;
	}

	if (!ReadProcessMemoryStringA(hProcess,
				     lpBaseOfDll + name,
				     namebuf,
				     namebuf_sz)) {
		warnw("ReadProcessMemoryStringA in %ls at offset %lu",
		      GetMappedFileNameWStatic(hProcess, lpBaseOfDll), name);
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
		warnw("ReadProcessMemory(ordinal) in %ls at "
		      "address_of_name_ordinals[%" PRIu(size_t) "]",
		      GetMappedFileNameWStatic(hProcess, lpBaseOfDll), i);
		return NULL;
	}

	DWORD function;
	if (!ReadProcessMemoryCheck(hProcess,
				    &address_of_functions[ordinal],
				    &function)) {
		warnw("ReadProcessMemory(function) in %ls at "
		      "address_of_functions[%" PRIu16 "]",
		      GetMappedFileNameWStatic(hProcess, lpBaseOfDll), ordinal);
		return NULL;
	}

	return lpBaseOfDll + function;
}

typedef int (*iterate_functions_cb)(const char *name, void *addr, void *data);

static void iterate_functions(struct proc *p, void *lpBaseOfDll,
			      iterate_functions_cb cb, void *data)
{
	IMAGE_EXPORT_DIRECTORY export_dir = get_export_dir(p, lpBaseOfDll);

	SIZE_T namebuf_sz = 0;
	char *namebuf = NULL;

	for (size_t i = 0; i < export_dir.NumberOfNames; i++) {
		if (export_dir_name(p->hProcess, lpBaseOfDll, &export_dir, i,
				    &namebuf, &namebuf_sz) < 0)
			continue;

		void *function = export_dir_function(p->hProcess, lpBaseOfDll,
						     &export_dir, i);
		if (!function)
			continue;

		if (cb(namebuf, function, data))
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

	SIZE_T namebuf_sz = 0;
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
			break;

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

static int register_functions_cb(const char *name, void *address, void *data)
{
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
	extern void *pLoadLibraryW;
	extern void *pVirtualFree;

	pLoadLibraryW = p->pLoadLibraryW;
#if !defined(__i386__)
	/*
	 * On x86-32, arguments are on the stack. We also need to restore %esp
	 * and %ebp on return. Those constraint makes it harder to tail-call
	 * VirtualFree to free inject_data.
	 */
	pVirtualFree = p->pVirtualFree;
#endif

	p->injectlibstr_sz = (wcslen(injectlib) + 1) * sizeof(wchar_t);
	p->injectlibstr = VirtualAllocEx(p->hProcess, NULL, p->injectlibstr_sz,
					 MEM_COMMIT|MEM_RESERVE, PAGE_READWRITE);
	if (!p->injectlibstr)
		errw(1, "VirtualAllocEx");

	pinjectlibstr = p->injectlibstr;

	log_debugx("pinjectlibstr alloc: %p", pinjectlibstr);

	if (!WriteProcessMemory(p->hProcess,
				pinjectlibstr,
				injectlib,
				p->injectlibstr_sz,
				NULL))
		errw(1, "WriteProcessMemory");

	apc_exec(p, inject_data, inject_data_end - inject_data);
}

static DWORD handle_UNLOAD_DLL_DEBUG_EVENT(DEBUG_EVENT *ev)
{
	UNLOAD_DLL_DEBUG_INFO *di = &ev->u.UnloadDll;

	struct proc *p = trace_getproc(ev);
	if (!p)
		errx(1, "%s: trace_getproc", __func__);

	struct rb_node *node = rb_find(di->lpBaseOfDll, &p->dlls, proc_dll_cmp);
	if (!node) {
		warnx("%s: rb_find", __func__);
		return DBG_CONTINUE;
	}

	struct proc_dll *dll = rb_entry(node, struct proc_dll, node);

	log_debugx("Unloading %p", dll->lpBaseOfDll);

	rb_erase(&dll->node, &p->dlls);

	free(dll);

	return DBG_CONTINUE;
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

		log_debugx(" - P(%p %p: offset: %#" PRIu(ptrdiff_t) ")",
			   fn, hook->new_address, fn - hook->new_address);

		patch_entry(p->hProcess, fn, hook->new_address);
	}
}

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
	SIZE_T namebuf_sz = 0;

	for (size_t i = 0; i < dir_ent_import.Size / sizeof(*descriptors); i++) {
		if (!descriptors[i].Characteristics)
			break;

		uintptr_t *ilt = lpBaseOfDll + descriptors[i].OriginalFirstThunk;
		uintptr_t *iat = lpBaseOfDll + descriptors[i].FirstThunk;

		uintptr_t *end = lpBaseOfDll + dir_ent_import.VirtualAddress +
				dir_ent_import.Size;

		for (size_t j = 0; &ilt[j] < end; j++)
		{
			uintptr_t entry;
			if (!ReadProcessMemoryCheck(hProcess,
						&ilt[j],
						&entry))
				errw(1, "ReadProcessMemory(ILT[%" PRIu(size_t) "])", j);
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
	log_debugx("patching %ls, lpBaseOfDll: %p\n",
		   GetMappedFileNameWStatic(p->hProcess, lpBaseOfDll),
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

static DWORD handle_LOAD_DLL_DEBUG_EVENT(DEBUG_EVENT *ev)
{
	LOAD_DLL_DEBUG_INFO *di = &ev->u.LoadDll;

	struct proc *p = trace_getproc(ev);
	if (!p)
		errx(1, "%s: trace_getproc", __func__);

	log_debugx("load %ls, lpBaseOfDll: %p",
		   GetMappedFileNameWStatic(p->hProcess, di->lpBaseOfDll),
		   di->lpBaseOfDll);

	/* TODO: Use LdrLoadDll ? */
	if (!p->pLoadLibraryW)
		p->pLoadLibraryW =
			find_function(p, di->lpBaseOfDll, "LoadLibraryW");

	if (!p->pVirtualFree)
		p->pVirtualFree =
			find_function(p, di->lpBaseOfDll, "VirtualFree");

	if (!p->injected && p->pLoadLibraryW && p->pVirtualFree) {
		log_debugx("LoadLibraryW: %p, VirtualFree: %p",
			   p->pLoadLibraryW, p->pVirtualFree);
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

	if (!CloseHandle(di->hFile))
		warnw("%s: CloseHandle(%p)", __func__, di->hFile);

	return DBG_CONTINUE;
}

static void debug_loop(void)
{
	static DWORD (*debug_handlers[])(DEBUG_EVENT *) = {
#define X(Name) [Name] = handle_##Name
		X(LOAD_DLL_DEBUG_EVENT),
		X(UNLOAD_DLL_DEBUG_EVENT),
		X(CREATE_PROCESS_DEBUG_EVENT),
		X(CREATE_THREAD_DEBUG_EVENT),
		X(EXIT_PROCESS_DEBUG_EVENT),
#undef X
	};

	DEBUG_EVENT ev;
	while (WaitForDebugEvent(&ev, INFINITE)) {
		DWORD cont = DBG_EXCEPTION_NOT_HANDLED;

		if (ev.dwDebugEventCode < ARRSZE(debug_handlers) &&
		    debug_handlers[ev.dwDebugEventCode]) {
			cont = debug_handlers[ev.dwDebugEventCode](&ev);
		} else {
			log_debugx("Unsupported debug event (%ld)",
				   ev.dwDebugEventCode);
		}

		if (!cont)
			return;

		if (!ContinueDebugEvent(ev.dwProcessId, ev.dwThreadId, cont))
			warnw("ContinueDebugEvent");
	}
	errw(1, "WaitForDebugEvent");
}

static void help(const wchar_t *argv0)
{
	fwprintf(stderr,
		 L"Usage:\n"
		 "%s [-d] [-f] [-r] [-l inject.dll] -- ./my_exe.exe my_exe_flags...\n"
		 " -d\tenable debug logs\n"
		 " -l\tpath to library to inject\n"
		 " -f\tfollow fork\n"
		 " -r\tpatch hooks in IAT.\n",
		 argv0);
}

static wchar_t **parse_args(wchar_t **argv)
{
	while (*argv) {
		const wchar_t *p = *argv;
		if (p[0] != L'-')
			break;

		argv++;

		if (!wcscmp(p, L"--")) {
			break;
		} else if (!wcscmp(p, L"-l")) {
			if (!*argv)
				errx(1, "-l: Missing library path");
			injectlib = *argv;
			argv++;
		} else if (!wcscmp(p, L"-d")) {
			log_debug_enable = 1;
		} else if (!wcscmp(p, L"-f")) {
			follow_fork = 1;
		} else if (!wcscmp(p, L"-r")) {
			patch_entries = 0;
		} else {
			warnx("Unrecognized \"%ls\" flag.", p);
			help(argv[0]);
			exit(1);
		}
	}

	return argv;
}

int wmain(int argc, wchar_t **argv)
{
	(void) argc;

	wchar_t **cmdline = parse_args(argv + 1);
	if (!injectlib)
		errx(1, "missing -l flag");

	hInjectlib = CreateFileW(injectlib,
				 GENERIC_READ,
				 FILE_SHARE_READ,
				 NULL /* lpSecurityAttributes */,
				 OPEN_EXISTING,
				 FILE_ATTRIBUTE_NORMAL,
				 NULL /* hTemplateFile */);
	if (hInjectlib == INVALID_HANDLE_VALUE)
		errw(1, "CreateFileW(%ls)", injectlib);

	DWORD dwCreationFlags = DEBUG_PROCESS;
	if (!follow_fork)
		dwCreationFlags |= DEBUG_ONLY_THIS_PROCESS;

	PROCESS_INFORMATION pi = {};
	if (!CreateProcessWArray(cmdline[0]	/* lpApplicationName */,
				 cmdline,
				 NULL		/* lpProcessAttributes */,
				 NULL		/* lpThreadAttributes */,
				 TRUE		/* bInheritHandles */,
				 dwCreationFlags,
				 NULL		/* lpEnvironment */,
				 NULL		/* lpCurrentDirectory */,
				 &(STARTUPINFOW){ .cb = sizeof(STARTUPINFOW), },
				 &pi))
		errw(1, "CreateProcessAArray(%ls)", cmdline[0]);

	debug_loop();

	DWORD dwExitCode;
	if (!GetExitCodeProcess(pi.hProcess, &dwExitCode))
		errw(1, "GetExitCodeProcess");

	return dwExitCode;
}
