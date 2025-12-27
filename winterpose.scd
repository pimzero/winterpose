winterpose.exe(1)

# Name

winterpose - Like LD_PRELOAD but for Wine (and maybe Windows ?)

# SYNOPSIS

*./winterpose.exe* [*-d*] *-l* _path/to/lib.dll_ _my_exe.exe_ [_ARGS..._]

Exported functions in _path/to/lib.dll_ will override those in libraries loaded
in _my_exe.exe_.

*-l* _path/to/lib.dll_
	Inject the library at _path/to/lib.dll_ in _my_exe.exe_ process.

*-d*
	Enable debug logging.

*-f*
	Follow fork. Injects the library in child processes.
