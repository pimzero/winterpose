#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <windows.h>
#include <shlwapi.h> /* PathRemoveFileSpecW, PathCombineW */

#include "rbtree.h"
#include "utils.h"
#include "winhelpers.h"
#include "pe.h"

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
	size_t hooks_count;

	/* injected is true once we inject the library load APC */
	int injected;

	/* injectlib_loaded is true once our library has been loaded */
	int injectlib_loaded;

	/* Keep pointers to memory allocated in tracee, in order to free it. */
	void *injectlibstr;
	size_t injectlibstr_sz;

	struct rb_node node;

#if defined(__x86_64__)
	/* Differentiate between native and WoW64 target processes. */
	USHORT ProcessMachine;
#endif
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

#if defined(__x86_64__)
static USHORT get_ProcessMachine(HANDLE hProcess)
{
	USHORT process_machine, native_machine;
	if (!IsWow64Process2(hProcess, &process_machine, &native_machine))
		warnw("%s: IsWow64Process2", __func__);
	else
		return process_machine ?: native_machine;

	PROCESS_MACHINE_INFORMATION pmi = {};
	if (!GetProcessInformation(hProcess, ProcessMachineTypeInfo, &pmi,
				   sizeof(pmi)))
		errw(1, "%s: GetProcessInformation", __func__);

	return pmi.ProcessMachine;
}
#endif

static int trace_newproc(DWORD dwProcessId, HANDLE hProcess, HANDLE hThread)
{
	struct proc *p = xmalloc(sizeof(*p));

	memset(p, 0, sizeof(*p));

	p->hProcess = hProcess;
	p->hThread = hThread;
	p->dwProcessId = dwProcessId;

#if defined(__x86_64__)
	p->ProcessMachine = get_ProcessMachine(hProcess);
#endif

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
	struct nthdrs *nthdrs = new_nthdrs(p->hProcess, lpBaseOfDll);
	IMAGE_EXPORT_DIRECTORY export_dir = get_export_dir(nthdrs);
	free_nthdrs(nthdrs);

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
 * find_function_ex looks for a function by name in the range [start, end],
 * allowing faster lookups when searching multiple names, if they are sorted.
 *
 * It returns a struct find_function_ex_res where:
 *  - fn: The address of the function, if found, or NULL.
 *  - next: the index of fn, or the latest index used for comparison.
 *  - cmp: the result of strcmp between name and the function at index next.
 */
struct find_function_ex_res {
	void *fn;
	int cmp;
	size_t next;
};

static struct find_function_ex_res find_function_ex(HANDLE hProcess,
						    void *lpBaseOfDll,
						    const char *name,
						    IMAGE_EXPORT_DIRECTORY *export_dir,
						    int min, int max)
{
	struct find_function_ex_res res = {};

	if (!export_dir->NumberOfNames)
		return res;

	if (export_dir->NumberOfNames >= INT_MAX)
		errx(1, "export_dir->NumberOfNames >= INT_MAX");

	if ((int)export_dir->NumberOfNames < min)
		errx(1, "export_dir->NumberOfNames < min or 0");

	if (max > (int)export_dir->NumberOfNames - 1)
		max = export_dir->NumberOfNames - 1;

	SIZE_T namebuf_sz = 0;
	char *namebuf = NULL;

	/*
	 * Symbols can be found with bisect, as done in wine:
	 * https://gitlab.winehq.org/wine/wine/-/blob/fe1175af410d/dlls/ntdll/loader.c#L1062
	 */
	while (min <= max) {
		size_t mid = res.next = (min + max) / 2;
		if (export_dir_name(hProcess, lpBaseOfDll, export_dir, mid,
				    &namebuf, &namebuf_sz) < 0)
			break;

		res.cmp = strcmp(namebuf, name);
		if (res.cmp > 0) {
			max = mid - 1;
		} else if (res.cmp < 0) {
			min = mid + 1;
		} else {
			res.fn = export_dir_function(hProcess, lpBaseOfDll,
						     export_dir, mid);
			break;
		}
	}
	free(namebuf);
	return res;
}

static void *find_function(struct proc *p, void *lpBaseOfDll,
			      const char *name)
{
	size_t start = 0;
	struct nthdrs *nthdrs = new_nthdrs(p->hProcess, lpBaseOfDll);
	IMAGE_EXPORT_DIRECTORY export_dir = get_export_dir(nthdrs);
	free_nthdrs(nthdrs);

	return find_function_ex(p->hProcess, lpBaseOfDll, name, &export_dir,
				start, INT_MAX).fn;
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
	struct nthdrs *nthdrs = new_nthdrs(p->hProcess, lpBaseOfDll);
	IMAGE_EXPORT_DIRECTORY export_dir = get_export_dir(nthdrs);
	free_nthdrs(nthdrs);

	p->hooks = xcalloc(export_dir.NumberOfNames + 1, sizeof(*p->hooks));
	p->hooks_count = export_dir.NumberOfNames;

	struct hook_function *ptr = p->hooks;

	iterate_functions(p, lpBaseOfDll, register_functions_cb, &ptr);
	/*
	 * iterate_functions() iterates in alphabetical order, so p->hooks
	 * is already sorted.
	 */
}

#if defined(__x86_64__)
/*
 * We can't use QueueUserAPC from native x86-64 to WoW64 processes.
 *
 * Quoting from
 * https://learn.microsoft.com/en-us/windows/win32/api/processthreadsapi/nf-processthreadsapi-queueuserapc:
 *
 * > if a 64-bit process queues an APC to a 32-bit process or vice versa,
 * > addresses will be incorrect and the application will crash.
 *
 * The issue is explained in great details at
 * https://repnz.github.io/posts/apc/wow64-user-apc/
 *
 * This issue could be solved by using NtQueueApcThread directly. However, it
 * would mean we depend on an undocumented and unstable interface. Instead,
 * let's create a WoW64 process whose only job is to call QueueUserAPC.
 */
static DWORD QueueUserAPC32(PAPCFUNC pfnAPC, HANDLE hThread, ULONG_PTR dwData)
{
	wchar_t dir[MAX_PATH];
	if (!GetModuleFileNameW(NULL, dir, ARRSZE(dir)))
		errw(1, "%s: GetModuleFileNameW", __func__);

	if (!PathRemoveFileSpecW(dir))
		errw(1, "%s: PathRemoveFileSpecW", __func__);

	wchar_t path[MAX_PATH];
	if (!PathCombineW(path, dir, L"QueueUserAPC32.exe"))
		errw(1, "%s: PathCombineW", __func__);

	/* Make hThread inheritable */
	if (!DuplicateHandle(GetCurrentProcess(),
			     hThread,
			     GetCurrentProcess(),
			     &hThread,
			     THREAD_SET_CONTEXT,
			     TRUE /* bInheritHandle */,
			     0))
		errw(1, "%s: DuplicateHandle", __func__);

	typedef wchar_t ptrstr_t[sizeof(void*) * sizeof(wchar_t) + sizeof("0x")];
	ptrstr_t pfnAPC_str = L"", hThread_str = L"", dwData_str = L"";

	swprintf(pfnAPC_str, ARRSZE(pfnAPC_str), L"%p", pfnAPC);
	swprintf(hThread_str, ARRSZE(hThread_str), L"%p", hThread);
	swprintf(dwData_str, ARRSZE(dwData_str), L"%lx", dwData);

	PROCESS_INFORMATION pi = {};
	if (!CreateProcessWArray(path,
				 (wchar_t *[]){path, pfnAPC_str, hThread_str, dwData_str, NULL},
				 NULL		/* lpProcessAttributes */,
				 NULL		/* lpThreadAttributes */,
				 TRUE		/* bInheritHandles */,
				 0,		/* dwCreationFlags */
				 NULL		/* lpEnvironment */,
				 NULL		/* lpCurrentDirectory */,
				 &(STARTUPINFOW){ .cb = sizeof(STARTUPINFOW), },
				 &pi))
		errw(1, "%s: CreateProcessAArray(%ls)", __func__, path);

	if (WaitForSingleObject(pi.hProcess, INFINITE) != WAIT_OBJECT_0)
		warnw("%s: WaitForSingleObject", __func__);

	if (!CloseHandle(pi.hThread))
		warnw("%s: CloseHandle(pi.hThread: %p)", __func__, pi.hThread);

	if (!CloseHandle(pi.hProcess))
		warnw("%s: CloseHandle(pi.hProcess: %p)", __func__, pi.hProcess);

	if (!CloseHandle(hThread))
		warnw("%s: CloseHandle(hThread: %p)", __func__, hThread);
	return 1;
}
#endif

static void apc_exec(struct proc *p, const void *code, size_t size)
{
	void *apc_cb = VirtualAllocEx(p->hProcess, NULL, size,
				      MEM_COMMIT|MEM_RESERVE, PAGE_EXECUTE_READWRITE);
	if (!apc_cb)
		errw(1, "VirtualAllocEx");

	log_debugx("apc_cb: %p", apc_cb);

	if (!WriteProcessMemory(p->hProcess, apc_cb, code, size, NULL))
		errw(1, "WriteProcessMemory");

#if defined(__x86_64__)
	if (p->ProcessMachine == IMAGE_FILE_MACHINE_I386) {
		if (!QueueUserAPC32(apc_cb, p->hThread, 0))
			errw(1, "QueueUserAPC32");
		return;
	}
#endif

	if (!QueueUserAPC(apc_cb, p->hThread, 0))
		errw(1, "QueueUserAPC");
}

static void do_inject32(struct proc *p)
{
	extern uint32_t pinjectlibstr32;
	extern const char inject_data32[];
	extern const char inject_data_end32[];
	extern uint32_t pLoadLibraryW32;

	pLoadLibraryW32 = (uintptr_t)p->pLoadLibraryW;
	/*
	 * On x86-32, arguments are on the stack. We also need to restore %esp
	 * and %ebp on return. Those constraint makes it harder to tail-call
	 * VirtualFree to free inject_data, so we just leak it.
	 */

	p->injectlibstr_sz = (wcslen(injectlib) + 1) * sizeof(wchar_t);
	p->injectlibstr = VirtualAllocEx(p->hProcess, NULL, p->injectlibstr_sz,
					 MEM_COMMIT|MEM_RESERVE, PAGE_READWRITE);
	if (!p->injectlibstr)
		errw(1, "VirtualAllocEx");

	pinjectlibstr32 = (uintptr_t)p->injectlibstr;

	log_debugx("pinjectlibstr32 alloc: %p", p->injectlibstr);

	if (!WriteProcessMemory(p->hProcess,
				p->injectlibstr,
				injectlib,
				p->injectlibstr_sz,
				NULL))
		errw(1, "WriteProcessMemory");

	apc_exec(p, inject_data32, inject_data_end32 - inject_data32);
}

#if defined(__x86_64__)
static void do_inject64(struct proc *p)
{
	extern void *pinjectlibstr64;
	extern const char inject_data64[];
	extern const char inject_data_end64[];
	extern void *pLoadLibraryW64;
	extern void *pVirtualFree64;

	pLoadLibraryW64 = p->pLoadLibraryW;
	pVirtualFree64 = p->pVirtualFree;

	p->injectlibstr_sz = (wcslen(injectlib) + 1) * sizeof(wchar_t);
	p->injectlibstr = VirtualAllocEx(p->hProcess, NULL, p->injectlibstr_sz,
					 MEM_COMMIT|MEM_RESERVE, PAGE_READWRITE);
	if (!p->injectlibstr)
		errw(1, "VirtualAllocEx");

	pinjectlibstr64 = p->injectlibstr;

	log_debugx("pinjectlibstr alloc: %p", pinjectlibstr64);

	if (!WriteProcessMemory(p->hProcess,
				pinjectlibstr64,
				injectlib,
				p->injectlibstr_sz,
				NULL))
		errw(1, "WriteProcessMemory");

	apc_exec(p, inject_data64, inject_data_end64 - inject_data64);
}
#endif

static void do_inject(struct proc *p)
{
#if defined(__x86_64__)
	switch (p->ProcessMachine) {
	case IMAGE_FILE_MACHINE_AMD64:
		return do_inject64(p);
	case IMAGE_FILE_MACHINE_I386:
		return do_inject32(p);
	default:
		errx(1, "%s: Unsupported ProcessMachine %#x", __func__,
		     p->ProcessMachine);
	}
#else
	do_inject32(p);
#endif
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

static void patch_entry32(HANDLE hProcess, void *oldaddr, void *newaddr)
{
	extern uint32_t jmp_abs_dst32;
	extern const char jmp_abs_data32[];
	extern const char jmp_abs_data_end32[];

	if ((uintptr_t)newaddr > (uintptr_t)UINT32_MAX)
		errx(1, "%p is too big for 32bit pointer.", newaddr);

	jmp_abs_dst32 = (uintptr_t)newaddr;

	if (!WriteProcessMemory(hProcess,
				oldaddr,
				jmp_abs_data32,
				jmp_abs_data_end32 - jmp_abs_data32,
				NULL))
		errw(1, "WriteProcessMemory");
}

#if defined(__x86_64__)
static void patch_entry64(HANDLE hProcess, void *oldaddr, void *newaddr)
{
	extern uint64_t jmp_abs_dst64;
	extern const char jmp_abs_data64[];
	extern const char jmp_abs_data_end64[];

	jmp_abs_dst64 = (uint64_t)newaddr;

	if (!WriteProcessMemory(hProcess,
				oldaddr,
				jmp_abs_data64,
				jmp_abs_data_end64 - jmp_abs_data64,
				NULL))
		errw(1, "WriteProcessMemory");
}
#endif

static void patch_entry(struct proc *p, void *oldaddr, void *newaddr)
{
	log_debugx("%s(%p, %p)", __func__, oldaddr, newaddr);

#if defined(__x86_64__)
	switch (p->ProcessMachine) {
	case IMAGE_FILE_MACHINE_AMD64:
		return patch_entry64(p->hProcess, oldaddr, newaddr);
	case IMAGE_FILE_MACHINE_I386:
		return patch_entry32(p->hProcess, oldaddr, newaddr);
	default:
		errx(1, "%s: Unsupported ProcessMachine %#x", __func__,
		     p->ProcessMachine);
	}
#else
	patch_entry32(p->hProcess, oldaddr, newaddr);
#endif
}

static void patch_dll_exports(struct proc *p, void *lpBaseOfDll)
{
	struct nthdrs *nthdrs = new_nthdrs(p->hProcess, lpBaseOfDll);
	IMAGE_EXPORT_DIRECTORY export_dir = get_export_dir(nthdrs);
	free_nthdrs(nthdrs);

	/*
	 * p->hooks and the names in AddressOfNames are both sorted. In order to
	 * reduce the number of steps, we consider p->hooks as a binary tree,
	 * and do a pre-order traversal. For each node, we find the index in
	 * AddressOfNames where this node would be found, and use it to split
	 * AddressOfNames between the 2 children.
	 */

	struct stack_entry {
		int start, end; /* array bounds in p->hooks */
		int l, r; /* array bounds in AddressOfNames */
	};

	/*
	 * The maximum number of stack entries is 1 + 2 * log2(p->hooks_count).
	 * log2(p->hooks_count) <= log2(SIZE_MAX)
	 * log2(SIZE_MAX) = CHAR_BIT * sizeof(size_t) = 64
	 */
	struct stack_entry stack[1 + CHAR_BIT * sizeof(size_t) * 2];
	int sp = 0;
#define PUSH(Start, End, L, R) \
	stack[sp++] = (struct stack_entry) { \
		.start = (Start), .end = (End), .l = (L), .r = (R) \
	}

	PUSH(0, p->hooks_count, 0, export_dir.NumberOfNames - 1);

	do {
		struct stack_entry cur = stack[--sp];
		int mid = (cur.start + cur.end) / 2;
		struct hook_function *hook = &p->hooks[mid];

		if (cur.start >= cur.end)
			continue;

		if (cur.l > cur.r)
			continue;

		struct find_function_ex_res find =
			find_function_ex(p->hProcess, lpBaseOfDll, hook->name,
					 &export_dir, cur.l, cur.r);
		if (find.fn)
			patch_entry(p, find.fn, hook->new_address);

		PUSH(cur.start, mid, cur.l, find.next - (find.cmp >= 0));
		PUSH(mid + 1,  cur.end, find.next + (find.cmp <= 0),  cur.r);
	} while (sp);

#undef PUSH
}

static int hooks_bsearch_cb(const void *k, const void *v)
{
	const struct hook_function *hook_function = v;
	return strcmp(k, hook_function->name);
}

struct patch_dll_imports_cb {
	char *namebuf;
	SIZE_T namebuf_sz;
	struct proc *p;
};

static void patch_dll_imports_ilt_entry_cb(const struct nthdrs *nthdrs,
					   const IMAGE_IMPORT_DESCRIPTOR *desc,
					   SIZE_T index,
					   uintptr_t value,
					   void *data)
{
	struct patch_dll_imports_cb *d = data;

	IMAGE_IMPORT_BY_NAME *import_by_name = nthdrs->lpBaseOfDll + value;
	if (!ReadProcessMemoryStringA(nthdrs->hProcess, &import_by_name->Name,
				      &d->namebuf, &d->namebuf_sz))
		errw(1, "%s: ReadProcessMemoryStringA", __func__);

	struct hook_function *hook =
		bsearch(d->namebuf, d->p->hooks, d->p->hooks_count,
			sizeof(*d->p->hooks), hooks_bsearch_cb);
	if (hook)
		set_iat_entry(nthdrs, desc, index, (uintptr_t)hook->new_address);
}

static void patch_dll_imports_descriptors_cb(const struct nthdrs *nthdrs,
					     IMAGE_IMPORT_DESCRIPTOR *desc,
					     void *data)
{
	for_each_import_lookup_table_entry(nthdrs, desc,
					   patch_dll_imports_ilt_entry_cb,
					   data);
}

static void patch_dll_imports(struct proc *p, void *lpBaseOfDll)
{
	struct nthdrs *nthdrs = new_nthdrs(p->hProcess, lpBaseOfDll);
	struct patch_dll_imports_cb data = { .p = p, };

	for_each_import_descriptor(nthdrs, patch_dll_imports_descriptors_cb, &data);

	free(data.namebuf);
	free_nthdrs(nthdrs);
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
