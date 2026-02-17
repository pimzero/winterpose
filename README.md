winterpose
==========

`LD_PRELOAD` but for Wine (and maybe Windows?).

I wanted to hook a few functions but I couldn't figure out how to do DLL
sideloading, so I came up with this. All in all, it was a good learning
exercise about Windows internals.

Example (with wine):

```
$ cat sleep.c
#include <synchapi.h>

/* sleep very fast. */
void Sleep(DWORD dwMilliseconds) {
	(void) dwMilliseconds;
}
$ x86_64-w64-mingw32-cc -std=c99 -Wall -Wextra -municode  -shared -nostdlib   sleep.c -o sleep.dll
$ time ./winterpose.exe -l ./sleep.dll  -- /usr/lib/wine/x86_64-windows/timeout.exe 10
0074:err:vulkan:init_physical_devices Failed to enumerate physical devices, res -3
waiting since 9 sec. press a key to continue...

real	0m1.251s
user	0m0.018s
sys	0m0.097s
```

- [man page](winterpose.scd)
