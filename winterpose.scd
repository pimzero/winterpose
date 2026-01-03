winterpose.exe(1)

# Name

winterpose - Like LD_PRELOAD but for Wine (and maybe Windows ?)

# SYNOPSIS

*./winterpose.exe* [*-d*] [*-f*] [*-r*] *-l* _path/to/lib.dll_ _my_exe.exe_ [_ARGS..._]

# DESCRIPTION

Exported functions in _path/to/lib.dll_ will override those in libraries loaded
in _my_exe.exe_.

*-l* _path/to/lib.dll_
	Inject the library at _path/to/lib.dll_ in _my_exe.exe_ process.

*-d*
	Enable debug logging.

*-f*
	Follow fork. Injects the library in child processes.

*-r*
	Use "reverse" patching: patch IAT entries for each DLLs using the
	hooked functions, instead of patching the original functions entry
	points.

	This allows us to call the function from the injected library. Note that
	this means that calls no going through the IAT can call the original
	function directly (e.g. function pointers obtained with GetProcAddress).

# BUILING AN INJECT DLL

Any DLL with exported functions used as argument of the *-l* flag will see those
functions used as hooks - any exported function of the same name in other DLLs
will be replaced by calls to the functions in the injected DLL.

Any workflow that builds DLL can be used for that. For instance, with mingw
toolchain and GNU make:

Makefile:

```
CC=x86_64-w64-mingw32-cc

my_lib.dll: a_hook.o

%.dll:
	$(LINK.c) -shared $^ $(LDLIBS) -o $@
```

a_hook.c:

```
void a_hook_function(void) {
	/* Do whatever here */
}
```

Any call to `a_hook_function()` will go through the function in `my_lib.dll`
now, with a command line like `winterpose.exe -l my_lib.dll -- ...`.

# HOW IT WORKS

## PATCHING

By default, we patch the entry point of each function to hook with a jump to the
address of its injected version.

The original function becomes unusable.

```
  ┌─────────────────────────┐
  │ Any PE (exe/dll)        │
  ├─────────────────────────┤
  │  ...                    │
  │  ...                    │
  │  call my_func@orig.dll ═╪═╗
  │  ...                    │ ║
  │  ...                    │ ║
  └─────────────────────────┘ ║
                              ║
 ╔════════════════════════════╝
 ║
 ║ ┌────────────────────────────┐
 ║ │ orig.dll (Original DLL)    │
 ║ ├────────────────────────────┤
 ║ │  ...                       │
 ║ │  ...                       │
 ╚═╪> my_func:                  │
   │  jmp my_func@injected.dll ═╪═╗
   │  # ^ Patched by winterpose │ ║
   │  ...                       │ ║
   │  ...                       │ ║
   └────────────────────────────┘ ║
                                  ║
 ╔════════════════════════════════╝
 ║
 ║ ┌───────────────────────────┐
 ║ │ inject.dll (Injected DLL) │
 ║ ├───────────────────────────┤
 ║ │  ...                      │
 ║ │  ...                      │
 ╚═╪> my_func:                 │
   │  ... # Our injected code  │
   │  ...                      │
   │  ...                      │
   └───────────────────────────┘
```

In "reverse" mode (with the *-r* flag), we patch the IAT (Import Address Table):

```
  ┌─────────────────────────────┐
  │ Any PE (exe/dll)            │
  ├─────────────────────────────┤
  │  .section .text             │
  │  ...                        │
  │  ...                        │
  │  call qword [rel my_func] ══╪═╗
  │  ...                        │ ║
  │  ...                        │ ║
  │  .section .idata            │ ║
  │  ...                        │ ║
  │  ...                        │ ║
  │  my_func: <═════════════════╪═╝
  │  .quad my_func@inject.dll ══╪═╗
  │  # ^ This is the IAT entry  │ ║
  │  # Patched by winterpose    │ ║
  │  ...                        │ ║
  │  ...                        │ ║
  └─────────────────────────────┘ ║
                                  ║
 ╔════════════════════════════════╝
 ║
 ║ ┌───────────────────────────┐
 ║ │ inject.dll (Injected DLL) │
 ║ ├───────────────────────────┤
 ║ │  ...                      │
 ║ │  ...                      │
 ╚═╪> my_func:                 │
   │  ... # Our injected code  │
   │  ...                      │
   │  ...                      │
   └───────────────────────────┘
```

# REFERENCES

- https://learn.microsoft.com/en-us/windows/win32/debug/pe-format
- https://learn.microsoft.com/en-us/archive/msdn-magazine/2002/march/inside-windows-an-in-depth-look-into-the-win32-portable-executable-file-format-part-2
