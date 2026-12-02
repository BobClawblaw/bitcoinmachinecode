/* ws_util.c -- freestanding helpers for winsys (no C runtime is linked). */
#include "winsys.h"

void *__ws_memcpy(void *d, const void *s, size_t n)
{
	unsigned char *dp = d;
	const unsigned char *sp = s;
	while (n--)
		*dp++ = *sp++;
	return d;
}

void *__ws_memset(void *d, int c, size_t n)
{
	unsigned char *dp = d;
	while (n--)
		*dp++ = (unsigned char)c;
	return d;
}

void *__ws_memmove(void *d, const void *s, size_t n)
{
	unsigned char *dp = d;
	const unsigned char *sp = s;
	if (dp < sp) {
		while (n--)
			*dp++ = *sp++;
	} else {
		while (n--)
			dp[n] = sp[n];
	}
	return d;
}

int __ws_memcmp(const void *a, const void *b, size_t n)
{
	const unsigned char *x = a, *y = b;
	for (; n; n--, x++, y++)
		if (*x != *y)
			return *x - *y;
	return 0;
}

size_t ws_strlen(const char *s)
{
	size_t n = 0;
	while (s[n])
		n++;
	return n;
}

size_t ws_wcslen(const wchar_t *s)
{
	size_t n = 0;
	while (s[n])
		n++;
	return n;
}

/* ---- the heap malloc and winsys allocate from ----
 * A private heap created HEAP_NO_SERIALIZE (so Windows never turns on its
 * low-fragmentation front end, whose small-block paths take no heap lock)
 * and serialized by ws_heap_lock. fork holds that lock across the clone, so
 * the child's copy is never caught mid-update; with the process heap,
 * HeapLock left the LFH paths open and a forked child could hang in malloc. */
static HANDLE bmc_heap;
static volatile LONG heap_word;          /* 0 free, 1 held, 2 held + waiters */

HANDLE ws_heap(void)
{
	HANDLE h = bmc_heap;
	if (!h) {
		h = HeapCreate(HEAP_NO_SERIALIZE, 0, 0);
		HANDLE prev = InterlockedCompareExchangePointer((PVOID volatile *)&bmc_heap, h, NULL);
		if (prev) {
			HeapDestroy(h);
			h = prev;
		}
	}
	return h;
}

void ws_heap_lock(void)
{
	if (InterlockedCompareExchange(&heap_word, 1, 0) == 0)
		return;
	for (int i = 0; i < 100; i++) {
		YieldProcessor();
		if (heap_word == 0 && InterlockedCompareExchange(&heap_word, 1, 0) == 0)
			return;
	}
	LONG two = 2;
	while (InterlockedExchange(&heap_word, 2) != 0)
		WaitOnAddress(&heap_word, &two, sizeof two, INFINITE);
}

void ws_heap_unlock(void)
{
	/* a forked process wakes every waiter: it may have inherited
	 * WaitOnAddress entries for parent threads that were waiting on this
	 * lock during the fork (the fork itself holds it), and a single wake
	 * can go to one of those ghosts (ws_thread.c's FUTEX_WAKE) */
	if (InterlockedExchange(&heap_word, 0) == 2) {
		if (ws_is_root)
			WakeByAddressSingle((PVOID)&heap_word);
		else
			WakeByAddressAll((PVOID)&heap_word);
	}
}

/* the forked child: the lock was held by the forking thread (the child's
 * only one). Parent threads waiting on it at the fork left entries in the
 * inherited WaitOnAddress table; waking all on the word unlinks them. */
void ws_heap_reset_child(void)
{
	heap_word = 0;
	WakeByAddressAll((PVOID)&heap_word);
}

void *ws_heap_alloc(size_t n, int zero)
{
	HANDLE h = ws_heap();
	ws_heap_lock();
	void *p = HeapAlloc(h, zero ? HEAP_ZERO_MEMORY : 0, n ? n : 1);
	ws_heap_unlock();
	return p;
}

void *ws_heap_realloc(void *p, size_t n)
{
	HANDLE h = ws_heap();
	ws_heap_lock();
	void *r = HeapReAlloc(h, 0, p, n ? n : 1);
	ws_heap_unlock();
	return r;
}

void ws_heap_free(void *p)
{
	if (!p)
		return;
	HANDLE h = ws_heap();
	ws_heap_lock();
	HeapFree(h, 0, p);
	ws_heap_unlock();
}

size_t ws_heap_size(void *p)
{
	HANDLE h = ws_heap();
	ws_heap_lock();
	SIZE_T n = HeapSize(h, 0, p);
	ws_heap_unlock();
	return n;
}

void *ws_alloc(size_t n)
{
	return ws_heap_alloc(n, 1);
}

void ws_free(void *p)
{
	ws_heap_free(p);
}

wchar_t *ws_utf8_to_w(const char *s)
{
	int n = MultiByteToWideChar(CP_UTF8, 0, s, -1, NULL, 0);
	if (n <= 0)
		return NULL;
	wchar_t *w = ws_alloc((size_t)n * sizeof(wchar_t));
	if (w)
		MultiByteToWideChar(CP_UTF8, 0, s, -1, w, n);
	return w;
}

char *ws_w_to_utf8(const wchar_t *w)
{
	int n = WideCharToMultiByte(CP_UTF8, 0, w, -1, NULL, 0, NULL, NULL);
	if (n <= 0)
		return NULL;
	char *s = ws_alloc((size_t)n);
	if (s)
		WideCharToMultiByte(CP_UTF8, 0, w, -1, s, n, NULL, NULL);
	return s;
}

i64 ws_err(DWORD e)
{
	switch (e) {
	case ERROR_FILE_NOT_FOUND: case ERROR_PATH_NOT_FOUND: case ERROR_INVALID_DRIVE:
	case ERROR_BAD_NETPATH: case ERROR_BAD_PATHNAME: case ERROR_DIRECTORY:
		return -L_ENOENT;
	case ERROR_ACCESS_DENIED: case ERROR_SHARING_VIOLATION: case ERROR_LOCK_VIOLATION:
	case ERROR_PRIVILEGE_NOT_HELD: case ERROR_CANNOT_MAKE:
		return -L_EACCES;
	case ERROR_DELETE_PENDING:
		return -L_ENOENT;
	case ERROR_FILE_EXISTS: case ERROR_ALREADY_EXISTS:
		return -L_EEXIST;
	case ERROR_INVALID_HANDLE:
		return -L_EBADF;
	case ERROR_NOT_ENOUGH_MEMORY: case ERROR_OUTOFMEMORY: case ERROR_COMMITMENT_LIMIT:
		return -L_ENOMEM;
	case ERROR_DISK_FULL: case ERROR_HANDLE_DISK_FULL:
		return -L_ENOSPC;
	case ERROR_DIR_NOT_EMPTY:
		return -L_ENOTEMPTY;
	case ERROR_BROKEN_PIPE: case ERROR_NO_DATA: case ERROR_PIPE_NOT_CONNECTED:
		return -L_EPIPE;
	case ERROR_FILENAME_EXCED_RANGE:
		return -L_ENAMETOOLONG;
	case ERROR_NEGATIVE_SEEK: case ERROR_INVALID_PARAMETER: case ERROR_INVALID_NAME:
		return -L_EINVAL;
	case ERROR_NOT_SAME_DEVICE:
		return -L_EXDEV;
	case ERROR_WRITE_PROTECT:
		return -L_EROFS;
	case ERROR_TOO_MANY_OPEN_FILES:
		return -L_EMFILE;
	case ERROR_NOT_SUPPORTED: case ERROR_CALL_NOT_IMPLEMENTED:
		return -L_EOPNOTSUPP;
	case ERROR_IO_PENDING:
		return -L_EAGAIN;
	case ERROR_OPERATION_ABORTED:
		return -L_EINTR;
	default:
		return -L_EIO;
	}
}

i64 ws_wsaerr(int e)
{
	switch (e) {
	case WSAEWOULDBLOCK: return -L_EAGAIN;
	case WSAEINPROGRESS: return -L_EINPROGRESS;
	case WSAEALREADY: return -L_EALREADY;
	case WSAENOTSOCK: return -L_ENOTSOCK;
	case WSAEDESTADDRREQ: return -L_EDESTADDRREQ;
	case WSAEMSGSIZE: return -L_EMSGSIZE;
	case WSAEPROTOTYPE: return -L_EPROTOTYPE;
	case WSAENOPROTOOPT: return -L_ENOPROTOOPT;
	case WSAEPROTONOSUPPORT: return -L_EPROTONOSUPPORT;
	case WSAEOPNOTSUPP: return -L_EOPNOTSUPP;
	case WSAEAFNOSUPPORT: case WSAEPFNOSUPPORT: return -L_EAFNOSUPPORT;
	case WSAEADDRINUSE: return -L_EADDRINUSE;
	case WSAEADDRNOTAVAIL: return -L_EADDRNOTAVAIL;
	case WSAENETDOWN: return -L_ENETDOWN;
	case WSAENETUNREACH: return -L_ENETUNREACH;
	case WSAENETRESET: case WSAECONNRESET: return -L_ECONNRESET;
	case WSAECONNABORTED: return -L_ECONNABORTED;
	case WSAENOBUFS: return -L_ENOBUFS;
	case WSAEISCONN: return -L_EISCONN;
	case WSAENOTCONN: return -L_ENOTCONN;
	case WSAESHUTDOWN: return -L_EPIPE;
	case WSAETIMEDOUT: return -L_ETIMEDOUT;
	case WSAECONNREFUSED: return -L_ECONNREFUSED;
	case WSAEHOSTDOWN: return -L_EHOSTDOWN;
	case WSAEHOSTUNREACH: return -L_EHOSTUNREACH;
	case WSAEINTR: return -L_EINTR;
	case WSAEBADF: return -L_EBADF;
	case WSAEACCES: return -L_EACCES;
	case WSAEFAULT: return -L_EFAULT;
	case WSAEINVAL: return -L_EINVAL;
	case WSAEMFILE: return -L_EMFILE;
	default: return -L_EIO;
	}
}

/* to fd 2 when it is open (a forked process's PEB stderr handle is not
 * inherited), else the standard handle */
void ws_write_stderr(const char *s)
{
	DWORD w;
	HANDLE h = NULL;
	ws_desc *d = ws_fd_get(2);
	if (d) {
		if (d->type == FT_CONSOLE || d->type == FT_PIPE || d->type == FT_FILE)
			h = d->h;
		ws_desc_put(d);
	}
	if (!h)
		h = GetStdHandle(STD_ERROR_HANDLE);
	WriteFile(h, s, (DWORD)ws_strlen(s), &w, NULL);
}

void ws_fatal(const char *msg)
{
	ws_write_stderr("bmc_win fatal: ");
	ws_write_stderr(msg);
	ws_write_stderr("\n");
	ExitProcess(127);
}

void ws_fmt_u64(char *buf, u64 v)
{
	char t[24];
	int i = 0;
	do {
		t[i++] = (char)('0' + v % 10);
		v /= 10;
	} while (v);
	while (i)
		*buf++ = t[--i];
	*buf = 0;
}

/* clang emits a reference to _fltused for floating point on MSVC targets */
int _fltused = 0;

/* ---- stack protector (sspstrong frames on a Windows triple use the MSVC
 * names). The cookie is seeded at entry (ws_entry.c). ---- */
uintptr_t __security_cookie = 0x2B992DDFA232ULL;

void __security_check_cookie(uintptr_t c)
{
	if (c != __security_cookie)
		ws_fatal("stack smashing detected (security cookie)");
}

/* ---- dynamic library loading for libbitcoinkernel.dll (Win64 ABI) ---- */
WSAPI void *__bmc_win_dlopen(const char *path, char *errbuf, size_t errcap)
{
	if (!path || !path[0]) {
		if (errbuf && errcap > 0) {
			const char *m = "empty library path";
			size_t n = ws_strlen(m);
			if (n >= errcap) n = errcap - 1;
			__ws_memcpy(errbuf, m, n);
			errbuf[n] = 0;
		}
		return NULL;
	}
	wchar_t *wpath = ws_utf8_to_w(path);
	if (!wpath) {
		if (errbuf && errcap > 0) errbuf[0] = 0;
		return NULL;
	}
	HMODULE mod = LoadLibraryW(wpath);
	DWORD err = mod ? 0 : GetLastError();
	ws_free(wpath);
	if (!mod && errbuf && errcap > 0) {
		const char *pfx = "LoadLibraryW failed (win32 err=";
		char num[24];
		ws_fmt_u64(num, (u64)err);
		size_t p1 = ws_strlen(pfx), p2 = ws_strlen(num);
		size_t pos = 0;
		for (size_t i = 0; i < p1 && pos + 1 < errcap; i++) errbuf[pos++] = pfx[i];
		for (size_t i = 0; i < p2 && pos + 1 < errcap; i++) errbuf[pos++] = num[i];
		if (pos + 1 < errcap) errbuf[pos++] = ')';
		errbuf[pos] = 0;
	}
	return (void *)mod;
}

WSAPI void *__bmc_win_dlsym(void *handle, const char *sym)
{
	if (!handle || !sym || !sym[0])
		return NULL;
	return (void *)GetProcAddress((HMODULE)handle, sym);
}

WSAPI void __bmc_win_dlclose(void *handle)
{
	if (handle)
		FreeLibrary((HMODULE)handle);
}
