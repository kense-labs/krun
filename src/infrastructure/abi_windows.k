namespace krun_abi_windows;

import std;
import os;

fn emit_win_shim() {
    write_stdout("""
#ifndef _WIN32_WINNT
#define _WIN32_WINNT 0x0A00
#endif
#define FD_SETSIZE 512
#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <io.h>
#include <fcntl.h>
#include <winsock2.h>
#include <ws2tcpip.h>
#include <afunix.h>
#include <windows.h>
#include <winioctl.h>
#include <psapi.h>
#include <bcrypt.h>

static int g_bin_init = 0;
static HMODULE g_winmm = NULL;
typedef uint32_t (__stdcall *krun_tbp_fn)(uint32_t);
static void krun_win_timer_cleanup(void) {
    if (g_winmm) {
        krun_tbp_fn fn = (krun_tbp_fn)GetProcAddress(g_winmm, "timeEndPeriod");
        if (fn) fn(1);
    }
}
static void ensure_binary_stdio(void) {
    if (!g_bin_init) {
        _setmode(0, _O_BINARY);
        _setmode(1, _O_BINARY);
        g_winmm = LoadLibraryA("winmm.dll");
        if (g_winmm) {
            krun_tbp_fn fn = (krun_tbp_fn)GetProcAddress(g_winmm, "timeBeginPeriod");
            if (fn) { fn(1); atexit(krun_win_timer_cleanup); }
        }
        g_bin_init = 1;
    }
}

static int krun_utf8_to_wide_path(const uint8_t *path, wchar_t *out, int cap) {
    if (!path || cap < 8) return 0;
    int wl = MultiByteToWideChar(CP_UTF8, 0, (const char *)path, -1, out, cap);
    if (wl <= 0) return 0;
    if (wl >= 240 && wl + 4 < cap && out[0] != L'\\' && out[1] == L':') {
        memmove(out + 4, out, (size_t)wl * sizeof(wchar_t));
        out[0] = L'\\'; out[1] = L'\\'; out[2] = L'?'; out[3] = L'\\';
        for (int i = 4; i < wl + 4; i++) if (out[i] == L'/') out[i] = L'\\';
        wl += 4;
    }
    return wl;
}

/* The CRI event loop owns all its sockets. Keep CRT descriptors separate. */
#define KRU_BASE 65536
#define KRU_MAX 384
static SOCKET kru_fds[KRU_MAX];
static int kru_initialized;
static int kru_init(void) {
    if (kru_initialized) return 1;
    WSADATA w;
    if (WSAStartup(MAKEWORD(2,2), &w)) return 0;
    for (int n=0;n<KRU_MAX;n++) kru_fds[n]=INVALID_SOCKET;
    kru_initialized=1; return 1;
}
static SOCKET kru_handle(int32_t fd) {
    if (!kru_initialized || fd<KRU_BASE || fd>=KRU_BASE+KRU_MAX) return INVALID_SOCKET;
    return kru_fds[fd-KRU_BASE];
}
static int32_t kru_insert(SOCKET s) {
    if (s==INVALID_SOCKET) return -1;
    SetHandleInformation((HANDLE)s,HANDLE_FLAG_INHERIT,0);
    for (int i=0;i<KRU_MAX;i++) if(kru_fds[i]==INVALID_SOCKET) {
        kru_fds[i]=s;
        return i+KRU_BASE;
    }
    closesocket(s);return -1;
}
int32_t krun_posix_socket(int32_t d, int32_t t, int32_t p) {
    if(d!=AF_UNIX || p || !kru_init())return -1;
    /* Windows supports AF_UNIX stream sockets. Datagram pod endpoints are
       represented by loopback UDP ports because Winsock has no AF_UNIX DGRAM
       provider on the supported target. krun_posix_bind maps the portable
       /u<port> name to that loopback port. */
    SOCKET s = (t == SOCK_DGRAM) ? socket(AF_INET, SOCK_DGRAM, 0) : socket(d, t, p);
    return kru_insert(s);
}
static int kru_address(const uint8_t *a,uint32_t l, SOCKADDR_UN *sa) {
    if(!a||l<4||l>sizeof(*sa)||a[0]!=AF_UNIX||a[1]!=0||a[l-1]!=0)return 0;
    memset(sa,0,sizeof(*sa));
    sa->sun_family = AF_UNIX;
    const char *src = (const char *)(a + 2);
    size_t plen = l - 3;
    /* krun's portable pod paths use /tmp, while Windows creates them under
       the process temp directory. Resolve that prefix before Winsock bind or
       connect so the same path contract works on both hosts. */
    if (plen > 5 && !memcmp(src, "/tmp/", 5)) {
        char tmp[MAX_PATH];
        DWORD n = GetTempPathA(MAX_PATH, tmp);
        if (n > 0 && n < MAX_PATH) {
            while (n > 0 && (tmp[n - 1] == '\\' || tmp[n - 1] == '/')) n--;
            const char *tail = src + 5;
            size_t rest = plen - 5;
            if (rest >= 9 && !memcmp(tail, "knix-pod-", 9)) {
                tail += 9;
                rest -= 9;
                if ((size_t)n + 1 + 1 + rest + 1 > sizeof(sa->sun_path)) return 0;
                memcpy(sa->sun_path, tmp, n);
                sa->sun_path[n++] = '\\';
                sa->sun_path[n++] = 'k';
                memcpy(sa->sun_path + n, tail, rest);
                n += rest;
                sa->sun_path[n] = 0;
                for (size_t i = 0; i < n; i++) if (sa->sun_path[i] == '/') sa->sun_path[i] = '\\';
                return 1;
            }
            if ((size_t)n + 1 + rest + 1 > sizeof(sa->sun_path)) return 0;
            memcpy(sa->sun_path, tmp, n);
            sa->sun_path[n++] = '\\';
            memcpy(sa->sun_path + n, tail, rest);
            n += rest;
            sa->sun_path[n] = 0;
            for (size_t i = 0; i < n; i++) if (sa->sun_path[i] == '/') sa->sun_path[i] = '\\';
            return 1;
        }
    }
    if (plen + 1 > sizeof(sa->sun_path)) return 0;
    memcpy(sa->sun_path, src, plen);
    sa->sun_path[plen] = 0;
    for(unsigned i=0;i<plen;i++)if(sa->sun_path[i]==47)sa->sun_path[i]=92;
    return 1;
}
int32_t krun_posix_bind(int32_t f,const uint8_t *a,uint32_t l){
    SOCKADDR_UN sa;
    if(!kru_address(a,l,&sa))return -1;
    SOCKET h = kru_handle(f);
    int rc = bind(h,(struct sockaddr *)&sa,sizeof(sa));
    if (rc == 0) return 0;
    /* Translate a portable pod UDP endpoint to loopback when the socket was
       created as the Windows UDP fallback above. */
    const char *p = strrchr(sa.sun_path, '\\');
    if (p && p[1] == 'u') {
        char *end = NULL;
        long port = strtol(p + 2, &end, 10);
        if (end && *end == 0 && port > 0 && port <= 65535) {
            struct sockaddr_in in; memset(&in,0,sizeof(in));
            in.sin_family = AF_INET; in.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
            in.sin_port = htons((u_short)port);
            return bind(h,(struct sockaddr *)&in,sizeof(in));
        }
    }
    return rc;
}
int32_t krun_posix_listen(int32_t f,int32_t b){return listen(kru_handle(f),b);}
int32_t krun_posix_accept(int32_t f,uint64_t a,uint64_t l){
    (void)a;(void)l;
    return kru_insert(accept(kru_handle(f),NULL,NULL));
}
int32_t krun_posix_connect(int32_t f,const uint8_t *a,uint32_t l){
    SOCKADDR_UN sa;
    if(!kru_address(a,l,&sa))return -1;
    return connect(kru_handle(f),(struct sockaddr *)&sa,sizeof(sa));
}
static int kru_owner(HANDLE proc, uint8_t *dst) {
    HANDLE token;
    if(!OpenProcessToken(proc,TOKEN_QUERY,&token))return 0;
    DWORD need=0;
    int ok=GetTokenInformation(token,TokenUser,dst,512,&need);
    CloseHandle(token);
    return ok;
}
int32_t krun_unix_peer_cred(int32_t fd,int32_t *u,int32_t *g,int32_t *p){
    /* Winsock on 4090 fills the PID and reports zero bytes returned. */
    ULONG pid=0;DWORD n=0;
    if (WSAIoctl(kru_handle(fd),SIO_AF_UNIX_GETPEERPID,NULL,0,&pid,sizeof(pid),&n,NULL,NULL) ||
        (n && n!=sizeof(pid)) || !pid) return -1;
    HANDLE proc=OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION,FALSE,pid);
    if(!proc)return -1;
    union {TOKEN_USER sid;uint8_t bytes[512];} caller,peer;
    int same=kru_owner(GetCurrentProcess(),caller.bytes) && kru_owner(proc,peer.bytes) &&
             EqualSid(caller.sid.User.Sid,peer.sid.User.Sid);
    CloseHandle(proc);
    if(!same)return -1;
    /* Only a verified same-owner connection can enter this branch. */
    *u=0;*g=-1;*p=(int32_t)pid;
    return 0;
}
int32_t krun_socket_set_timeouts(int32_t fd,int32_t r,int32_t s) {
    SOCKET h=kru_handle(fd);
    if(h==INVALID_SOCKET)return -1;
    return setsockopt(h,SOL_SOCKET,SO_RCVTIMEO,(char *)&r,sizeof(r)) ||
           setsockopt(h,SOL_SOCKET,SO_SNDTIMEO,(char *)&s,sizeof(s)) ? -1 : 0;
}
int32_t krun_win_read_link(const uint8_t *path,uint8_t *buf,int32_t cap) {
    wchar_t wp[4096];
    if(!krun_utf8_to_wide_path(path,wp,4096))return -1;
    DWORD attr=GetFileAttributesW(wp);
    if(attr==INVALID_FILE_ATTRIBUTES || !(attr&FILE_ATTRIBUTE_REPARSE_POINT))return -1;
    HANDLE h=CreateFileW(wp,0,FILE_SHARE_READ|FILE_SHARE_WRITE|FILE_SHARE_DELETE,NULL,
                        OPEN_EXISTING,FILE_FLAG_OPEN_REPARSE_POINT|FILE_FLAG_BACKUP_SEMANTICS,NULL);
    if(h==INVALID_HANDLE_VALUE)return -1;
    union {DWORD t;BYTE data[16384];} b;
    DWORD len=0;
    BOOL ok=DeviceIoControl(h,FSCTL_GET_REPARSE_POINT,NULL,0,b.data,sizeof(b.data),&len,NULL);
    CloseHandle(h);
    if(!ok||len<20||b.t!=IO_REPARSE_TAG_SYMLINK)return -1;
    WORD offset=0,size=0;
    memcpy(&offset,b.data+12,2);memcpy(&size,b.data+14,2);
    if(!size || (offset&1) || (size&1) || 20u+offset+size>len)return -1;
    int count=WideCharToMultiByte(CP_UTF8,WC_ERR_INVALID_CHARS,(LPCWCH)(b.data+20+offset),
                                  size/2,(char *)buf,cap,NULL,NULL);
    if(count<=0)return -1;
    for(int i=0;i<count;i++){if(!buf[i])return -1;if(buf[i]==92)buf[i]=47;}
    return count;
}

int64_t krun_posix_read(int32_t fd, uint8_t *buf, uint64_t count) {
    if (fd == 0) ensure_binary_stdio();
    unsigned int n = count > 0x7fffffffULL ? 0x7fffffffU : (unsigned int)count;
    if(fd>=KRU_BASE)return recv(kru_handle(fd),(char *)buf,n,0);
    return (int64_t)_read(fd, buf, n);
}

int64_t krun_posix_write(int32_t fd, const uint8_t *buf, uint64_t count) {
    if (fd == 1) ensure_binary_stdio();
    unsigned int n = count > 0x7fffffffULL ? 0x7fffffffU : (unsigned int)count;
    if(fd>=KRU_BASE)return send(kru_handle(fd),(const char *)buf,n,0);
    return (int64_t)_write(fd, buf, n);
}

int32_t krun_posix_close(int32_t fd) {
    if(fd<KRU_BASE)return _close(fd);
    SOCKET h=kru_handle(fd);if(h==INVALID_SOCKET)return -1;
    kru_fds[fd-KRU_BASE]=INVALID_SOCKET;
    return closesocket(h);
}
int32_t krun_posix_unlink(const uint8_t *path) {
    wchar_t wp[1024];
    if (krun_utf8_to_wide_path(path, wp, 1024) <= 0) return -1;
    return DeleteFileW(wp) ? 0 : -1;
}
int32_t krun_reserve_dir(const uint8_t *path) { wchar_t wp[1024]; return krun_utf8_to_wide_path(path, wp, 1024) > 0 && CreateDirectoryW(wp, NULL) ? 0 : -1; }
int32_t krun_posix_rename(const uint8_t *o, const uint8_t *n) {
    wchar_t wo[1024], wn[1024];
    if (krun_utf8_to_wide_path(o, wo, 1024) <= 0 || krun_utf8_to_wide_path(n, wn, 1024) <= 0) return -1;
    for (int attempt = 0; attempt < 8; attempt++) {
        if (MoveFileExW(wo, wn, MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH)) return 0;
        DWORD err = GetLastError();
        if (err != ERROR_SHARING_VIOLATION && err != ERROR_ACCESS_DENIED) return -1;
        Sleep((DWORD)(attempt + 1) * 5);
    }
    return -1;
}

int32_t krun_parent_pid(void) { return -1; }
int32_t krun_cri_install_stop(void) { return -1; }
int32_t krun_cri_stopping(void) { return 0; }
int32_t krun_broker_lifecycle_init(void) { return 0; }
int32_t krun_broker_stopping(void) { return 0; }
void krun_broker_lifecycle_close(void) {}
static int32_t krun_open_lock(const uint8_t *path, int attempts) {
    wchar_t w[32768];
    if (!krun_utf8_to_wide_path(path, w, 32768)) return -1;
    for (int i = 0; i < attempts; ++i) {
        HANDLE h = CreateFileW(w, GENERIC_READ | GENERIC_WRITE, 0, NULL,
                               OPEN_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
        if (h != INVALID_HANDLE_VALUE) {
            int fd = _open_osfhandle((intptr_t)h, _O_BINARY | _O_NOINHERIT | _O_RDWR);
            if (fd < 0) CloseHandle(h);
            return fd;
        }
        if (GetLastError() != ERROR_SHARING_VIOLATION) return -1;
        if (i + 1 < attempts) Sleep(5);
    }
    return -1;
}
int32_t krun_image_index_lock(const uint8_t *path) { return krun_open_lock(path, 2000); }
// Lifecycle callers implement their own bounded retries.
int32_t krun_cri_lock(const uint8_t *path) { return krun_open_lock(path, 1); }
int32_t krun_cri_prepare_socket(const uint8_t *path) {
    wchar_t w[4096];
    if(!krun_utf8_to_wide_path(path,w,4096))return -1;
    return GetFileAttributesW(w)==INVALID_FILE_ATTRIBUTES && GetLastError()==ERROR_FILE_NOT_FOUND ? 0 : -1;
}
int32_t krun_posix_kill(int32_t pid, int32_t sig) {
    if (pid <= 0) return -1;
    DWORD access = sig == 0 ? PROCESS_QUERY_LIMITED_INFORMATION : PROCESS_TERMINATE;
    HANDLE h = OpenProcess(access, FALSE, (DWORD)pid);
    if (!h) return -1;
    int32_t rc = 0;
    if (sig == 0) {
        DWORD code = 0;
        if (!GetExitCodeProcess(h, &code) || code != STILL_ACTIVE) rc = -1;
    } else {
        if (!TerminateProcess(h, 137)) rc = -1;
    }
    CloseHandle(h);
    return rc;
}

typedef struct { int32_t fd; int16_t events; int16_t revents; } KrunPollFd;

int32_t krun_posix_poll(KrunPollFd *fds, uint32_t nfds, int32_t timeout_ms) {
    if (nfds == 0 || !fds) return 0;
    if(fds[0].fd>=KRU_BASE){
        fd_set readset;
        FD_ZERO(&readset);
        for(uint32_t i=0;i<nfds;i++){
            fds[i].revents=0;
            SOCKET h=kru_handle(fds[i].fd);
            if(h==INVALID_SOCKET)return -1;
            FD_SET(h,&readset);
        }
        struct timeval t={timeout_ms/1000, (timeout_ms%1000)*1000};
        int n=select(0,&readset,NULL,NULL,timeout_ms<0?NULL:&t);
        if(n>0)for(uint32_t i=0;i<nfds;i++)if(FD_ISSET(kru_handle(fds[i].fd),&readset))fds[i].revents=1;
        return n;
    }
    if (fds[0].fd >= 0) {
        if (fds[0].fd == 0) ensure_binary_stdio();
        HANDLE h = (fds[0].fd == 0) ? GetStdHandle(STD_INPUT_HANDLE) : (HANDLE)_get_osfhandle(fds[0].fd);
        if (h == INVALID_HANDLE_VALUE || !h) return -1;
        DWORD ftype = GetFileType(h);
        if (ftype == FILE_TYPE_PIPE) {
            if (fds[0].fd == 0 && timeout_ms < 0) {
                fds[0].revents = 1;
                return 1;
            }
            DWORD avail = 0;
            int waited = 0;
            int spins = 0;
            for (;;) {
                if (!PeekNamedPipe(h, NULL, 0, NULL, &avail, NULL)) {
                    fds[0].revents = 16;
                    return 1;
                }
                if (avail > 0) {
                    fds[0].revents = 1;
                    return 1;
                }
                if (timeout_ms >= 0 && waited >= timeout_ms) return 0;
                if (spins < 4) {
                    SwitchToThread();
                    spins++;
                    continue;
                }
                Sleep(1);
                waited += 1;
            }
        }
        fds[0].revents = 1;
        return 1;
    }
    return 0;
}

int32_t krun_posix_fork(void) { return -1; }
int32_t krun_posix_setsid(void) { return -1; }
int32_t krun_posix_waitpid(int32_t p, int32_t *s, int32_t o) { (void)p; (void)s; (void)o; return -1; }

/* Windows Job/ConPTY process engine */
typedef void *KRUN_HPCON;
typedef HRESULT (WINAPI *fn_CreatePseudoConsole)(COORD, HANDLE, HANDLE, DWORD, KRUN_HPCON *);
typedef HRESULT (WINAPI *fn_ResizePseudoConsole)(KRUN_HPCON, COORD);
typedef void (WINAPI *fn_ClosePseudoConsole)(KRUN_HPCON);

static int wbuf_push(wchar_t **buf, size_t *len, size_t *cap, wchar_t c) {
    if (*len + 2 >= *cap) {
        size_t ncap = (*cap == 0) ? 256 : (*cap * 2);
        wchar_t *nb = (wchar_t *)realloc(*buf, ncap * sizeof(wchar_t));
        if (!nb) return 0;
        *buf = nb;
        *cap = ncap;
    }
    (*buf)[(*len)++] = c;
    (*buf)[*len] = 0;
    return 1;
}

static void append_quoted_warg(wchar_t **buf, size_t *len, size_t *cap, const char *arg, int alen) {
    int wlen = MultiByteToWideChar(CP_UTF8, 0, arg, alen, NULL, 0);
    wchar_t *w = (wchar_t *)malloc(((size_t)wlen + 1) * sizeof(wchar_t));
    if (!w) return;
    MultiByteToWideChar(CP_UTF8, 0, arg, alen, w, wlen);
    w[wlen] = 0;
    int need_q = (wlen == 0);
    for (int i = 0; i < wlen; i++) if (w[i] == L' ' || w[i] == (wchar_t)9 || w[i] == L'"') need_q = 1;
    if (!need_q) {
        for (int i = 0; i < wlen; i++) wbuf_push(buf, len, cap, w[i]);
    } else {
        wbuf_push(buf, len, cap, L'"');
        int bs = 0;
        for (int i = 0; i < wlen; i++) {
            if (w[i] == (wchar_t)92) { bs++; }
            else if (w[i] == L'"') {
                for (int k = 0; k < bs * 2 + 1; k++) wbuf_push(buf, len, cap, (wchar_t)92);
                wbuf_push(buf, len, cap, L'"');
                bs = 0;
            } else {
                for (int k = 0; k < bs; k++) wbuf_push(buf, len, cap, (wchar_t)92);
                bs = 0;
                wbuf_push(buf, len, cap, w[i]);
            }
        }
        for (int k = 0; k < bs * 2; k++) wbuf_push(buf, len, cap, (wchar_t)92);
        wbuf_push(buf, len, cap, L'"');
    }
    free(w);
}

static wchar_t *build_wcmdline(const uint8_t *argv_nul, int64_t argv_len) {
    wchar_t *cmd = NULL;
    size_t len = 0, cap = 0;
    int argc = 0;
    for (int64_t off = 0; off < argv_len; ) {
        int64_t end = off;
        while (end < argv_len && argv_nul[end] != 0) end++;
        if (end > off) {
            if (argc > 0) wbuf_push(&cmd, &len, &cap, L' ');
            append_quoted_warg(&cmd, &len, &cap, (const char *)(argv_nul + off), (int)(end - off));
            argc++;
        }
        off = end + 1;
    }
    return cmd;
}

static int krun_wenv_cmp(const void *a, const void *b) {
    const wchar_t *sa = *(const wchar_t *const *)a;
    const wchar_t *sb = *(const wchar_t *const *)b;
    return _wcsicmp(sa, sb);
}

static wchar_t *build_wenv(const uint8_t *env_nul, int64_t env_len) {
    if (!env_nul || env_len <= 0) return NULL;
    wchar_t **items = NULL;
    size_t count = 0, icap = 0;
    for (int64_t off = 0; off < env_len; ) {
        int64_t end = off;
        while (end < env_len && env_nul[end] != 0) end++;
        if (end > off) {
            int wl = MultiByteToWideChar(CP_UTF8, 0, (const char *)(env_nul + off), (int)(end - off), NULL, 0);
            wchar_t *w = (wchar_t *)malloc(((size_t)wl + 1) * sizeof(wchar_t));
            if (w) {
                MultiByteToWideChar(CP_UTF8, 0, (const char *)(env_nul + off), (int)(end - off), w, wl);
                w[wl] = 0;
                if (count >= icap) {
                    size_t nicap = (icap == 0) ? 16 : (icap * 2);
                    wchar_t **nitems = (wchar_t **)realloc(items, nicap * sizeof(wchar_t *));
                    if (nitems) { items = nitems; icap = nicap; }
                    else { free(w); w = NULL; }
                }
                if (w && items) items[count++] = w;
                else free(w);
            }
        }
        off = end + 1;
    }
    if (!items || count == 0) { free(items); return NULL; }
    qsort(items, count, sizeof(wchar_t *), krun_wenv_cmp);
    wchar_t *blk = NULL;
    size_t len = 0, cap = 0;
    for (size_t i = 0; i < count; i++) {
        for (const wchar_t *p = items[i]; *p; p++) wbuf_push(&blk, &len, &cap, *p);
        wbuf_push(&blk, &len, &cap, 0);
        free(items[i]);
    }
    free(items);
    if (!blk) return NULL;
    wbuf_push(&blk, &len, &cap, 0);
    return blk;
}

typedef struct {
    int used;
    int is_pty;
    HANDLE h_proc;
    HANDLE h_job;
    HANDLE h_in_w;
    HANDLE h_out_r;
    HANDLE h_err_r;
    KRUN_HPCON h_pty;
    int done;
    int exit_code;
    int64_t cpu_ms;
    int64_t peak_rss;
    int64_t pids_peak;
    int was_sigkill;
} KrunWinSlot;

#define KRUN_MAX_SLOTS 64
static KrunWinSlot g_wslots[KRUN_MAX_SLOTS];

static int win_alloc_slot(void) {
    for (int i = 0; i < KRUN_MAX_SLOTS; i++) {
        if (!g_wslots[i].used) {
            memset(&g_wslots[i], 0, sizeof(g_wslots[i]));
            g_wslots[i].used = 1;
            return i + 1;
        }
    }
    return -1;
}

/* The CRI loop reserves each slot and owns it after the worker joins.
   The worker owns the command line, standard handles and startup state. */
typedef struct { wchar_t *args; HANDLE worker; int slot; } KrunLaunch;
static KrunLaunch krun_launches[KRUN_MAX_SLOTS];
static HANDLE krun_launch_gate;
static DWORD WINAPI krun_launch_worker(LPVOID raw) {
    KrunLaunch *ctx=(KrunLaunch *)raw;
    KrunWinSlot *s=&g_wslots[ctx->slot];
    SECURITY_ATTRIBUTES sa={sizeof(sa),NULL,TRUE};
    HANDLE out_w=NULL,err_w=NULL,in=INVALID_HANDLE_VALUE;
    PROCESS_INFORMATION pi={0};
    STARTUPINFOEXW sx={0};
    JOBOBJECT_EXTENDED_LIMIT_INFORMATION info={0};
    SIZE_T bytes=0;
    BOOL initialized=FALSE;
    int launched=0;
    if(WaitForSingleObject(krun_launch_gate,INFINITE)!=WAIT_OBJECT_0)return 1;
    s->h_job=CreateJobObjectW(NULL,NULL);
    info.BasicLimitInformation.LimitFlags=JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
    if(!s->h_job||!SetInformationJobObject(s->h_job,JobObjectExtendedLimitInformation,&info,sizeof(info)))goto done;
    if(!CreatePipe(&s->h_out_r,&out_w,&sa,65536) || !CreatePipe(&s->h_err_r,&err_w,&sa,65536))goto done;
    if(!SetHandleInformation(s->h_out_r,HANDLE_FLAG_INHERIT,0)||
       !SetHandleInformation(s->h_err_r,HANDLE_FLAG_INHERIT,0))goto done;
    in=CreateFileW(L"NUL",GENERIC_READ,FILE_SHARE_READ|FILE_SHARE_WRITE,&sa,OPEN_EXISTING,0,NULL);
    if(in==INVALID_HANDLE_VALUE)goto done;
    sx.StartupInfo.cb=sizeof(sx);
    sx.StartupInfo.dwFlags=STARTF_USESTDHANDLES;
    sx.StartupInfo.hStdInput=in;sx.StartupInfo.hStdOutput=out_w;sx.StartupInfo.hStdError=err_w;
    HANDLE inherit[]={in,out_w,err_w};
    InitializeProcThreadAttributeList(NULL,2,0,&bytes);
    sx.lpAttributeList=(LPPROC_THREAD_ATTRIBUTE_LIST)calloc(1,bytes);
    if(!sx.lpAttributeList||!InitializeProcThreadAttributeList(sx.lpAttributeList,2,0,&bytes))goto done;
    initialized=TRUE;
    if(!UpdateProcThreadAttribute(sx.lpAttributeList,0,PROC_THREAD_ATTRIBUTE_HANDLE_LIST,inherit,sizeof(inherit),NULL,NULL))goto done;
    if(!UpdateProcThreadAttribute(sx.lpAttributeList,0,PROC_THREAD_ATTRIBUTE_JOB_LIST,&s->h_job,sizeof(HANDLE),NULL,NULL))goto done;
    if(!CreateProcessW(NULL,ctx->args,NULL,NULL,TRUE,CREATE_NO_WINDOW|CREATE_UNICODE_ENVIRONMENT|EXTENDED_STARTUPINFO_PRESENT,
                       NULL,NULL,&sx.StartupInfo,&pi))goto done;
    CloseHandle(pi.hThread);
    s->h_proc=pi.hProcess;
    launched=1;
done:
    if(initialized)DeleteProcThreadAttributeList(sx.lpAttributeList);
    free(sx.lpAttributeList);
    if(out_w)CloseHandle(out_w);
    if(err_w)CloseHandle(err_w);
    if(in!=INVALID_HANDLE_VALUE)CloseHandle(in);
    if(!launched){
        if(s->h_out_r)CloseHandle(s->h_out_r);
        if(s->h_err_r)CloseHandle(s->h_err_r);
        if(s->h_job)CloseHandle(s->h_job);
    }
    ReleaseSemaphore(krun_launch_gate,1,NULL);
    return launched?0:1;
}
int64_t krun_begin_cri_job(const uint8_t *argv,int64_t length){
    if(!krun_launch_gate)krun_launch_gate=CreateSemaphoreW(NULL,8,8,NULL);
    if(!krun_launch_gate)return -1;
    int slot=win_alloc_slot()-1;
    if(slot<0)return -1;
    KrunLaunch *ctx=&krun_launches[slot];
    ctx->args=build_wcmdline(argv,length);
    ctx->slot=slot;
    if(ctx->args)ctx->worker=CreateThread(NULL,0,krun_launch_worker,ctx,0,NULL);
    if(!ctx->args||!ctx->worker){
        free(ctx->args);ctx->args=NULL;
        g_wslots[slot].used=0;
        return -1;
    }
    return slot+1;
}
int32_t krun_check_cri_job(int64_t id,int32_t wait){
    if(id<=0||id>KRUN_MAX_SLOTS)return -1;
    KrunLaunch *ctx=&krun_launches[id-1];
    if(!ctx->worker)return -1;
    if(WaitForSingleObject(ctx->worker,wait?INFINITE:0)!=WAIT_OBJECT_0)return 0;
    DWORD code=1;
    GetExitCodeThread(ctx->worker,&code);
    CloseHandle(ctx->worker);ctx->worker=NULL;
    free(ctx->args);ctx->args=NULL;
    if(code){g_wslots[id-1].used=0;return -1;}
    return 1;
}

int64_t krun_job_spawn(const uint8_t *argv_nul, int64_t argv_len,
                       const uint8_t *cwd, int64_t cwd_len,
                       const uint8_t *env_nul, int64_t env_len,
                       const uint8_t *stdin_buf, int64_t stdin_len,
                       int64_t mem_max, int64_t pids_max, int64_t fsize_max,
                       int32_t net_mode, int32_t block_private,
                       const uint8_t *rw_nul, int64_t rw_len) {
    (void)fsize_max; (void)block_private; (void)rw_nul; (void)rw_len;
    wchar_t *cmdline = build_wcmdline(argv_nul, argv_len);
    if (!cmdline) return -1;
    int slot_id = win_alloc_slot();
    if (slot_id < 0) { free(cmdline); return -1; }

    wchar_t wcwd[1024];
    const wchar_t *cwd_ptr = NULL;
    if (cwd && cwd_len > 0) {
        int wl = MultiByteToWideChar(CP_UTF8, 0, (const char *)cwd, (int)cwd_len, wcwd, 1023);
        if (wl > 0) { wcwd[wl] = 0; cwd_ptr = wcwd; }
    }
    wchar_t *wenv = build_wenv(env_nul, env_len);

    SECURITY_ATTRIBUTES sa = { sizeof(sa), NULL, TRUE };
    HANDLE out_r = NULL, out_w = NULL, err_r = NULL, err_w = NULL, in_r = INVALID_HANDLE_VALUE;
    if (!CreatePipe(&out_r, &out_w, &sa, 65536) || !CreatePipe(&err_r, &err_w, &sa, 65536)) {
        if (out_r) CloseHandle(out_r);
        if (out_w) CloseHandle(out_w);
        if (err_r) CloseHandle(err_r);
        if (err_w) CloseHandle(err_w);
        free(cmdline); free(wenv); g_wslots[slot_id - 1].used = 0;
        return -1;
    }
    SetHandleInformation(out_r, HANDLE_FLAG_INHERIT, 0);
    SetHandleInformation(err_r, HANDLE_FLAG_INHERIT, 0);

    if (stdin_buf && stdin_len > 0) {
        if (stdin_len <= 65536) {
            /* Keep credentials/tokens and small stdin payloads in-memory via anonymous pipe (0 disk touch) */
            HANDLE p_in_r = NULL, p_in_w = NULL;
            if (CreatePipe(&p_in_r, &p_in_w, &sa, (DWORD)stdin_len + 4096)) {
                SetHandleInformation(p_in_w, HANDLE_FLAG_INHERIT, 0);
                DWORD wr = 0;
                BOOL wok = WriteFile(p_in_w, stdin_buf, (DWORD)stdin_len, &wr, NULL);
                CloseHandle(p_in_w);
                if (wok && wr == (DWORD)stdin_len) {
                    in_r = p_in_r;
                } else {
                    CloseHandle(p_in_r);
                }
            }
        }
        if (in_r == INVALID_HANDLE_VALUE) {
            wchar_t tdir[MAX_PATH], tfile[MAX_PATH];
            if (GetTempPathW(MAX_PATH, tdir) > 0 && GetTempFileNameW(tdir, L"kri", 0, tfile) != 0) {
                in_r = CreateFileW(tfile, GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_DELETE,
                                   &sa, CREATE_ALWAYS, FILE_ATTRIBUTE_TEMPORARY | FILE_FLAG_DELETE_ON_CLOSE, NULL);
                if (in_r != INVALID_HANDLE_VALUE) {
                    int64_t off = 0;
                    while (off < stdin_len) {
                        DWORD chunk = (stdin_len - off) > 65536 ? 65536 : (DWORD)(stdin_len - off);
                        DWORD wr = 0;
                        if (!WriteFile(in_r, stdin_buf + off, chunk, &wr, NULL) || wr == 0) break;
                        off += wr;
                    }
                    SetFilePointer(in_r, 0, NULL, FILE_BEGIN);
                }
            }
        }
    } else {
        in_r = CreateFileW(L"NUL", GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, &sa, OPEN_EXISTING, 0, NULL);
    }

    HANDLE h_job = CreateJobObjectW(NULL, NULL);
    if (h_job) {
        JOBOBJECT_EXTENDED_LIMIT_INFORMATION jeli;
        memset(&jeli, 0, sizeof(jeli));
        jeli.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
        if (pids_max > 0) {
            jeli.BasicLimitInformation.LimitFlags |= JOB_OBJECT_LIMIT_ACTIVE_PROCESS;
            jeli.BasicLimitInformation.ActiveProcessLimit = (DWORD)pids_max;
        }
        if (mem_max > 0) {
            jeli.BasicLimitInformation.LimitFlags |= JOB_OBJECT_LIMIT_JOB_MEMORY;
            jeli.JobMemoryLimit = (SIZE_T)mem_max;
        }
        SetInformationJobObject(h_job, JobObjectExtendedLimitInformation, &jeli, sizeof(jeli));
        if (net_mode >= 0) {
            JOBOBJECT_BASIC_UI_RESTRICTIONS uir;
            uir.UIRestrictionsClass = JOB_OBJECT_UILIMIT_DESKTOP | JOB_OBJECT_UILIMIT_DISPLAYSETTINGS
                                    | JOB_OBJECT_UILIMIT_EXITWINDOWS | JOB_OBJECT_UILIMIT_GLOBALATOMS
                                    | JOB_OBJECT_UILIMIT_READCLIPBOARD | JOB_OBJECT_UILIMIT_SYSTEMPARAMETERS
                                    | JOB_OBJECT_UILIMIT_WRITECLIPBOARD;
            SetInformationJobObject(h_job, JobObjectBasicUIRestrictions, &uir, sizeof(uir));
        }
    }

    STARTUPINFOW si;
    memset(&si, 0, sizeof(si));
    si.cb = sizeof(si);
    si.dwFlags = STARTF_USESTDHANDLES;
    si.hStdInput = in_r;
    si.hStdOutput = out_w;
    si.hStdError = err_w;
    PROCESS_INFORMATION pi;
    memset(&pi, 0, sizeof(pi));
    DWORD flags = CREATE_NO_WINDOW | CREATE_UNICODE_ENVIRONMENT | CREATE_SUSPENDED;
    BOOL ok = FALSE;
    if (net_mode >= 0) {
        HANDLE h_tok = NULL, h_restr = NULL;
        if (OpenProcessToken(GetCurrentProcess(), TOKEN_DUPLICATE | TOKEN_ASSIGN_PRIMARY | TOKEN_QUERY, &h_tok)) {
            if (CreateRestrictedToken(h_tok, DISABLE_MAX_PRIVILEGE, 0, NULL, 0, NULL, 0, NULL, &h_restr)) {
                ok = CreateProcessAsUserW(h_restr, NULL, cmdline, NULL, NULL, TRUE, flags, wenv, cwd_ptr, &si, &pi);
                CloseHandle(h_restr);
            }
            CloseHandle(h_tok);
        }
    }
    if (!ok) {
        ok = CreateProcessW(NULL, cmdline, NULL, NULL, TRUE, flags, wenv, cwd_ptr, &si, &pi);
    }
    CloseHandle(out_w);
    CloseHandle(err_w);
    if (in_r != INVALID_HANDLE_VALUE) CloseHandle(in_r);
    free(cmdline);
    free(wenv);
    if (!ok) {
        CloseHandle(out_r); CloseHandle(err_r);
        if (h_job) CloseHandle(h_job);
        g_wslots[slot_id - 1].used = 0;
        return -1;
    }
    if (h_job) AssignProcessToJobObject(h_job, pi.hProcess);
    ResumeThread(pi.hThread);
    CloseHandle(pi.hThread);
    KrunWinSlot *s = &g_wslots[slot_id - 1];
    s->h_proc = pi.hProcess;
    s->h_job = h_job;
    s->h_out_r = out_r;
    s->h_err_r = err_r;
    return (int64_t)slot_id;
}

/* Readiness probes do not need CRI job-stream plumbing.  Launch them through
   a small synchronous native path so gateway startup cannot inherit a stale
   Job Object slot or a pipe state from a previous workload. */
int32_t krun_probe_exec(const uint8_t *argv_nul, int64_t argv_len, int32_t timeout_ms) {
    wchar_t *cmdline = build_wcmdline(argv_nul, argv_len);
    if (!cmdline) return 127;
    STARTUPINFOW si;
    memset(&si, 0, sizeof(si));
    si.cb = sizeof(si);
    PROCESS_INFORMATION pi;
    memset(&pi, 0, sizeof(pi));
    BOOL ok = CreateProcessW(NULL, cmdline, NULL, NULL, FALSE,
                             CREATE_NO_WINDOW | CREATE_UNICODE_ENVIRONMENT,
                             NULL, NULL, &si, &pi);
    free(cmdline);
    if (!ok) return 127;
    DWORD wait_ms = timeout_ms > 0 ? (DWORD)timeout_ms : INFINITE;
    DWORD wr = WaitForSingleObject(pi.hProcess, wait_ms);
    if (wr == WAIT_TIMEOUT) {
        TerminateProcess(pi.hProcess, 124);
        WaitForSingleObject(pi.hProcess, 2000);
        CloseHandle(pi.hThread);
        CloseHandle(pi.hProcess);
        return 124;
    }
    DWORD code = 127;
    GetExitCodeProcess(pi.hProcess, &code);
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    return (int32_t)code;
}

int64_t krun_pty_spawn(const uint8_t *argv_nul, int64_t argv_len,
                       const uint8_t *cwd, int64_t cwd_len,
                       const uint8_t *env_nul, int64_t env_len,
                       int32_t use_pty, int32_t cols, int32_t rows,
                       int32_t net_mode, int32_t block_private,
                       const uint8_t *rw_nul, int64_t rw_len) {
    (void)block_private; (void)rw_nul; (void)rw_len;
    wchar_t *cmdline = build_wcmdline(argv_nul, argv_len);
    if (!cmdline) return -1;
    int slot_id = win_alloc_slot();
    if (slot_id < 0) { free(cmdline); return -1; }
    wchar_t wcwd[1024];
    const wchar_t *cwd_ptr = NULL;
    if (cwd && cwd_len > 0) {
        int wl = MultiByteToWideChar(CP_UTF8, 0, (const char *)cwd, (int)cwd_len, wcwd, 1023);
        if (wl > 0) { wcwd[wl] = 0; cwd_ptr = wcwd; }
    }
    wchar_t *wenv = build_wenv(env_nul, env_len);
    HANDLE in_r = NULL, in_w = NULL, out_r = NULL, out_w = NULL;
    SECURITY_ATTRIBUTES sa = { sizeof(sa), NULL, TRUE };
    if (!CreatePipe(&in_r, &in_w, &sa, 65536) || !CreatePipe(&out_r, &out_w, &sa, 65536)) {
        if (in_r) CloseHandle(in_r); if (in_w) CloseHandle(in_w);
        if (out_r) CloseHandle(out_r); if (out_w) CloseHandle(out_w);
        free(cmdline); free(wenv); g_wslots[slot_id - 1].used = 0; return -1;
    }
    SetHandleInformation(in_w, HANDLE_FLAG_INHERIT, 0);
    SetHandleInformation(out_r, HANDLE_FLAG_INHERIT, 0);

    HMODULE k32 = GetModuleHandleA("kernel32.dll");
    fn_CreatePseudoConsole pCreate = use_pty ? (fn_CreatePseudoConsole)GetProcAddress(k32, "CreatePseudoConsole") : NULL;
    KRUN_HPCON hpcon = NULL;
    if (pCreate) {
        COORD sz = { (SHORT)(cols > 0 ? cols : 80), (SHORT)(rows > 0 ? rows : 24) };
        if (FAILED(pCreate(sz, in_r, out_w, 0, &hpcon))) hpcon = NULL;
    }
    HANDLE h_job = CreateJobObjectW(NULL, NULL);
    if (h_job) {
        JOBOBJECT_EXTENDED_LIMIT_INFORMATION jeli;
        memset(&jeli, 0, sizeof(jeli));
        jeli.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
        SetInformationJobObject(h_job, JobObjectExtendedLimitInformation, &jeli, sizeof(jeli));
        if (net_mode >= 0) {
            JOBOBJECT_BASIC_UI_RESTRICTIONS uir;
            uir.UIRestrictionsClass = JOB_OBJECT_UILIMIT_DESKTOP | JOB_OBJECT_UILIMIT_DISPLAYSETTINGS
                                    | JOB_OBJECT_UILIMIT_EXITWINDOWS | JOB_OBJECT_UILIMIT_GLOBALATOMS
                                    | JOB_OBJECT_UILIMIT_READCLIPBOARD | JOB_OBJECT_UILIMIT_SYSTEMPARAMETERS
                                    | JOB_OBJECT_UILIMIT_WRITECLIPBOARD;
            SetInformationJobObject(h_job, JobObjectBasicUIRestrictions, &uir, sizeof(uir));
        }
    }
    PROCESS_INFORMATION pi;
    memset(&pi, 0, sizeof(pi));
    BOOL ok = FALSE;
    if (hpcon) {
        SIZE_T attr_sz = 0;
        InitializeProcThreadAttributeList(NULL, 1, 0, &attr_sz);
        LPPROC_THREAD_ATTRIBUTE_LIST al = (LPPROC_THREAD_ATTRIBUTE_LIST)malloc(attr_sz);
        if (al && InitializeProcThreadAttributeList(al, 1, 0, &attr_sz)) {
            UpdateProcThreadAttribute(al, 0, 0x00020016 /* PROC_THREAD_ATTRIBUTE_PSEUDOCONSOLE */, hpcon, sizeof(hpcon), NULL, NULL);
            STARTUPINFOEXW six;
            memset(&six, 0, sizeof(six));
            six.StartupInfo.cb = sizeof(six);
            six.lpAttributeList = al;
            ok = CreateProcessW(NULL, cmdline, NULL, NULL, FALSE, EXTENDED_STARTUPINFO_PRESENT | CREATE_UNICODE_ENVIRONMENT | CREATE_SUSPENDED, wenv, cwd_ptr, &six.StartupInfo, &pi);
            DeleteProcThreadAttributeList(al);
        }
        free(al);
        if (!ok) {
            fn_ClosePseudoConsole pClose = (fn_ClosePseudoConsole)GetProcAddress(k32, "ClosePseudoConsole");
            if (pClose) pClose(hpcon);
            hpcon = NULL;
        }
    }
    if (!ok) {
        STARTUPINFOW si;
        memset(&si, 0, sizeof(si));
        si.cb = sizeof(si);
        si.dwFlags = STARTF_USESTDHANDLES;
        si.hStdInput = in_r; si.hStdOutput = out_w; si.hStdError = out_w;
        ok = CreateProcessW(NULL, cmdline, NULL, NULL, TRUE, CREATE_NO_WINDOW | CREATE_UNICODE_ENVIRONMENT | CREATE_SUSPENDED, wenv, cwd_ptr, &si, &pi);
    }
    CloseHandle(in_r); CloseHandle(out_w);
    free(cmdline); free(wenv);
    if (!ok) {
        CloseHandle(in_w); CloseHandle(out_r);
        if (h_job) CloseHandle(h_job);
        if (hpcon) { fn_ClosePseudoConsole pClose = (fn_ClosePseudoConsole)GetProcAddress(k32, "ClosePseudoConsole"); if (pClose) pClose(hpcon); }
        g_wslots[slot_id - 1].used = 0;
        return -1;
    }
    if (h_job) AssignProcessToJobObject(h_job, pi.hProcess);
    ResumeThread(pi.hThread);
    CloseHandle(pi.hThread);
    KrunWinSlot *s = &g_wslots[slot_id - 1];
    s->is_pty = hpcon != NULL;
    s->h_proc = pi.hProcess;
    s->h_job = h_job;
    s->h_in_w = in_w;
    s->h_out_r = out_r;
    s->h_pty = hpcon;
    return (int64_t)slot_id;
}

int32_t krun_pty_resize(int64_t id, int32_t cols, int32_t rows) {
    if (id <= 0 || id > KRUN_MAX_SLOTS) return -1;
    KrunWinSlot *s = &g_wslots[id - 1];
    if (!s->used || !s->h_pty) return 0;
    fn_ResizePseudoConsole pResize = (fn_ResizePseudoConsole)GetProcAddress(GetModuleHandleA("kernel32.dll"), "ResizePseudoConsole");
    if (!pResize) return 0;
    COORD sz = { (SHORT)(cols > 0 ? cols : 80), (SHORT)(rows > 0 ? rows : 24) };
    return SUCCEEDED(pResize(s->h_pty, sz)) ? 0 : -1;
}

int32_t krun_session_close_input(int64_t id) {
    if (id <= 0 || id > KRUN_MAX_SLOTS) return -1;
    KrunWinSlot *s = &g_wslots[id - 1];
    if (!s->used || s->is_pty) return -1;
    if (s->h_in_w && !CloseHandle(s->h_in_w)) return -1;
    s->h_in_w = NULL;
    return 0;
}

int64_t krun_pty_write(int64_t id, const uint8_t *buf, int64_t len) {
    if (id <= 0 || id > KRUN_MAX_SLOTS || len <= 0) return 0;
    KrunWinSlot *s = &g_wslots[id - 1];
    if (!s->used || !s->h_in_w) return -1;
    DWORD wr = 0;
    if (!WriteFile(s->h_in_w, buf, (DWORD)len, &wr, NULL)) return -1;
    return (int64_t)wr;
}

int64_t krun_proc_read_out(int64_t id, uint8_t *buf, int64_t cap) {
    if (id <= 0 || id > KRUN_MAX_SLOTS || cap <= 0) return 0;
    KrunWinSlot *s = &g_wslots[id - 1];
    if (!s->used || !s->h_out_r) return 0;
    DWORD avail = 0;
    if (!PeekNamedPipe(s->h_out_r, NULL, 0, NULL, &avail, NULL) || avail == 0) return 0;
    DWORD want = avail > (DWORD)cap ? (DWORD)cap : avail;
    DWORD got = 0;
    if (!ReadFile(s->h_out_r, buf, want, &got, NULL)) return 0;
    return (int64_t)got;
}

int64_t krun_proc_read_err(int64_t id, uint8_t *buf, int64_t cap) {
    if (id <= 0 || id > KRUN_MAX_SLOTS || cap <= 0) return 0;
    KrunWinSlot *s = &g_wslots[id - 1];
    if (!s->used || !s->h_err_r) return 0;
    DWORD avail = 0;
    if (!PeekNamedPipe(s->h_err_r, NULL, 0, NULL, &avail, NULL) || avail == 0) return 0;
    DWORD want = avail > (DWORD)cap ? (DWORD)cap : avail;
    DWORD got = 0;
    if (!ReadFile(s->h_err_r, buf, want, &got, NULL)) return 0;
    return (int64_t)got;
}

int32_t krun_proc_signal(int64_t id, int32_t sig) {
    if (id <= 0 || id > KRUN_MAX_SLOTS) return -1;
    KrunWinSlot *s = &g_wslots[id - 1];
    if (!s->used) return -1;
    if (sig == 2 && s->is_pty && s->h_in_w) {
        uint8_t ctrlc = 3;
        DWORD wr = 0;
        return WriteFile(s->h_in_w, &ctrlc, 1, &wr, NULL) && wr == 1 ? 0 : -1;
    }
    if (s->h_job) return TerminateJobObject(s->h_job, 137) ? 0 : -1;
    return s->h_proc && TerminateProcess(s->h_proc, 137) ? 0 : -1;
}

int32_t krun_job_live(int64_t id) {
    if (id <= 0 || id > KRUN_MAX_SLOTS) return 0;
    KrunWinSlot *s = &g_wslots[id - 1];
    return s->used && !s->done && WaitForSingleObject(s->h_proc, 0) == WAIT_TIMEOUT;
}

int32_t krun_proc_poll_exit(int64_t id, int32_t *code_out) {
    if (id <= 0 || id > KRUN_MAX_SLOTS) return 1;
    KrunWinSlot *s = &g_wslots[id - 1];
    if (!s->used) return 1;
    if (s->done) { if (code_out) *code_out = s->exit_code; return 1; }
    if (WaitForSingleObject(s->h_proc, 0) == WAIT_OBJECT_0) {
        DWORD c = 0;
        GetExitCodeProcess(s->h_proc, &c);
        FILETIME ft_cr, ft_ex, ft_kt, ft_ut;
        if (GetProcessTimes(s->h_proc, &ft_cr, &ft_ex, &ft_kt, &ft_ut)) {
            ULARGE_INTEGER kt, ut;
            kt.LowPart = ft_kt.dwLowDateTime; kt.HighPart = ft_kt.dwHighDateTime;
            ut.LowPart = ft_ut.dwLowDateTime; ut.HighPart = ft_ut.dwHighDateTime;
            s->cpu_ms = (int64_t)((kt.QuadPart + ut.QuadPart) / 10000ULL);
        }
        PROCESS_MEMORY_COUNTERS pmc;
        if (K32GetProcessMemoryInfo(s->h_proc, &pmc, sizeof(pmc))) {
            s->peak_rss = (int64_t)pmc.PeakWorkingSetSize;
        }
        s->pids_peak = 1;
        if (s->h_job) {
            JOBOBJECT_BASIC_ACCOUNTING_INFORMATION jbai;
            if (QueryInformationJobObject(s->h_job, JobObjectBasicAccountingInformation, &jbai, sizeof(jbai), NULL)) {
                if ((int64_t)jbai.TotalProcesses > 0) s->pids_peak = (int64_t)jbai.TotalProcesses;
            }
            JOBOBJECT_EXTENDED_LIMIT_INFORMATION jeli;
            if (QueryInformationJobObject(s->h_job, JobObjectExtendedLimitInformation, &jeli, sizeof(jeli), NULL)) {
                if ((int64_t)jeli.PeakJobMemoryUsed > s->peak_rss) s->peak_rss = (int64_t)jeli.PeakJobMemoryUsed;
            }
        }
        s->done = 1;
        s->exit_code = (int32_t)c;
        if (code_out) *code_out = s->exit_code;
        return 1;
    }
    return 0;
}

int32_t krun_proc_metrics(int64_t id, int64_t *cpu_ms_out, int64_t *peak_rss_out,
                          int64_t *pids_peak_out, int32_t *sigkill_out) {
    if (id <= 0 || id > KRUN_MAX_SLOTS) return -1;
    KrunWinSlot *s = &g_wslots[id - 1];
    if (!s->used) return -1;
    if (cpu_ms_out) *cpu_ms_out = s->cpu_ms;
    if (peak_rss_out) *peak_rss_out = s->peak_rss;
    if (pids_peak_out) *pids_peak_out = s->pids_peak > 0 ? s->pids_peak : 1;
    if (sigkill_out) *sigkill_out = s->was_sigkill;
    return 0;
}

int32_t krun_spawn_detached(const uint8_t *argv_nul, int64_t argv_len) {
    wchar_t *cmdline = build_wcmdline(argv_nul, argv_len);
    if (!cmdline) return -1;
    STARTUPINFOW si;
    memset(&si, 0, sizeof(si));
    si.cb = sizeof(si);
    PROCESS_INFORMATION pi;
    memset(&pi, 0, sizeof(pi));
    BOOL ok = CreateProcessW(NULL, cmdline, NULL, NULL, FALSE,
                             DETACHED_PROCESS | CREATE_NEW_PROCESS_GROUP | CREATE_NO_WINDOW,
                             NULL, NULL, &si, &pi);
    free(cmdline);
    if (!ok) return -1;
    int32_t pid = (int32_t)pi.dwProcessId;
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    return pid;
}

int64_t krun_proc_rss_bytes(int64_t id) {
    if (id <= 0 || id > KRUN_MAX_SLOTS) return 0;
    KrunWinSlot *s = &g_wslots[id - 1];
    if (!s->used || !s->h_proc || s->done) return 0;
    PROCESS_MEMORY_COUNTERS pmc;
    if (K32GetProcessMemoryInfo(s->h_proc, &pmc, sizeof(pmc))) return (int64_t)pmc.WorkingSetSize;
    return 0;
}

void krun_proc_close(int64_t id) {
    if (id <= 0 || id > KRUN_MAX_SLOTS) return;
    KrunWinSlot *s = &g_wslots[id - 1];
    if (!s->used) return;
    if (!s->done) {
        if (s->h_job) TerminateJobObject(s->h_job, 137);
        if (s->h_proc) TerminateProcess(s->h_proc, 137);
        if (s->h_proc) WaitForSingleObject(s->h_proc, 2000);
    }
    if (s->h_pty) {
        fn_ClosePseudoConsole pClose = (fn_ClosePseudoConsole)GetProcAddress(GetModuleHandleA("kernel32.dll"), "ClosePseudoConsole");
        if (pClose) pClose(s->h_pty);
    }
    if (s->h_in_w) CloseHandle(s->h_in_w);
    if (s->h_out_r) CloseHandle(s->h_out_r);
    if (s->h_err_r) CloseHandle(s->h_err_r);
    if (s->h_job) CloseHandle(s->h_job);
    if (s->h_proc) CloseHandle(s->h_proc);
    memset(s, 0, sizeof(*s));
}

int64_t krun_self_open_fds(void) {
    DWORD cnt = 0;
    if (GetProcessHandleCount(GetCurrentProcess(), &cnt)) return (int64_t)cnt;
    return 12;
}

int64_t krun_self_rss_bytes(void) {
    PROCESS_MEMORY_COUNTERS pmc;
    if (K32GetProcessMemoryInfo(GetCurrentProcess(), &pmc, sizeof(pmc))) return (int64_t)pmc.WorkingSetSize;
    return 4 * 1024 * 1024;
}

int64_t krun_file_nlink(const uint8_t *path) {
    wchar_t wp[1024];
    int wl = MultiByteToWideChar(CP_UTF8, 0, (const char *)path, -1, wp, 1024);
    if (wl <= 0) return -1;
    HANDLE h = CreateFileW(wp, 0, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, NULL, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, NULL);
    if (h == INVALID_HANDLE_VALUE) return -1;
    BY_HANDLE_FILE_INFORMATION info;
    int64_t res = GetFileInformationByHandle(h, &info) ? (int64_t)info.nNumberOfLinks : -1;
    CloseHandle(h);
    return res;
}

int32_t krun_file_dev_ino(const uint8_t *path, uint64_t *dev_out, uint64_t *ino_out) {
    wchar_t wp[1024];
    int wl = MultiByteToWideChar(CP_UTF8, 0, (const char *)path, -1, wp, 1024);
    if (wl <= 0) return -1;
    HANDLE h = CreateFileW(wp, 0, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, NULL, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, NULL);
    if (h == INVALID_HANDLE_VALUE) return -1;
    BY_HANDLE_FILE_INFORMATION info;
    if (!GetFileInformationByHandle(h, &info)) { CloseHandle(h); return -1; }
    if (dev_out) *dev_out = (uint64_t)info.dwVolumeSerialNumber;
    if (ino_out) *ino_out = ((uint64_t)info.nFileIndexHigh << 32) | (uint64_t)info.nFileIndexLow;
    CloseHandle(h);
    return 0;
}

static DWORD WINAPI krun_win_stdin_to_sock(LPVOID arg) {
    SOCKET s = (SOCKET)(uintptr_t)arg;
    uint8_t buf[65536];
    for (;;) {
        int r = _read(0, buf, sizeof(buf));
        if (r <= 0) break;
        int off = 0;
        while (off < r) {
            int w = send(s, (const char *)(buf + off), r - off, 0);
            if (w <= 0) { shutdown(s, SD_SEND); return 0; }
            off += w;
        }
    }
    shutdown(s, SD_SEND);
    return 0;
}

int32_t krun_tcp_forward_stdio(int32_t port) {
    ensure_binary_stdio();
    WSADATA wsa;
    WSAStartup(MAKEWORD(2, 2), &wsa);
    SOCKET s = socket(AF_INET, SOCK_STREAM, 0);
    if (s == INVALID_SOCKET) return 1;
    struct sockaddr_in sa;
    memset(&sa, 0, sizeof(sa));
    sa.sin_family = AF_INET;
    sa.sin_port = htons((uint16_t)port);
    sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    if (connect(s, (struct sockaddr *)&sa, sizeof(sa)) != 0) { closesocket(s); return 1; }
    HANDLE th = CreateThread(NULL, 0, krun_win_stdin_to_sock, (LPVOID)(uintptr_t)s, 0, NULL);
    uint8_t buf[65536];
    for (;;) {
        int r = recv(s, (char *)buf, sizeof(buf), 0);
        if (r <= 0) break;
        int off = 0;
        while (off < r) {
            int w = _write(1, buf + off, (unsigned int)(r - off));
            if (w <= 0) break;
            off += w;
        }
    }
    shutdown(s, SD_BOTH);
    closesocket(s);
    if (th) { WaitForSingleObject(th, 500); CloseHandle(th); }
    return 0;
}

int32_t krun_set_sparse_file(const uint8_t *path) {
    wchar_t wp[1024];
    int wl = MultiByteToWideChar(CP_UTF8, 0, (const char *)path, -1, wp, 1024);
    if (wl <= 0) return -1;
    HANDLE h = CreateFileW(wp, GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, 0, NULL);
    if (h == INVALID_HANDLE_VALUE) return -1;
    DWORD br = 0;
    BOOL ok = DeviceIoControl(h, FSCTL_SET_SPARSE, NULL, 0, NULL, 0, &br, NULL);
    CloseHandle(h);
    return ok ? 0 : -1;
}

static HANDLE g_sparse_h[16];
int64_t krun_sparse_open(const uint8_t *path) {
    wchar_t wp[1024];
    int wl = MultiByteToWideChar(CP_UTF8, 0, (const char *)path, -1, wp, 1024);
    if (wl <= 0) return -1;
    int slot = -1;
    for (int i = 0; i < 16; i++) if (!g_sparse_h[i]) { slot = i; break; }
    if (slot < 0) return -1;
    HANDLE h = CreateFileW(wp, GENERIC_WRITE, FILE_SHARE_READ, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (h == INVALID_HANDLE_VALUE) return -1;
    DWORD br = 0;
    DeviceIoControl(h, FSCTL_SET_SPARSE, NULL, 0, NULL, 0, &br, NULL);
    g_sparse_h[slot] = h;
    return (int64_t)(slot + 1);
}
int64_t krun_sparse_write(int64_t fd, const uint8_t *buf, int64_t len) {
    if (fd <= 0 || fd > 16 || !g_sparse_h[fd - 1]) return -1;
    HANDLE h = g_sparse_h[fd - 1];
    int64_t off = 0;
    while (off < len) {
        DWORD chunk = (len - off) > 65536 ? 65536 : (DWORD)(len - off);
        DWORD wr = 0;
        if (!WriteFile(h, buf + off, chunk, &wr, NULL) || wr == 0) return -1;
        off += wr;
    }
    return off;
}
int32_t krun_sparse_skip(int64_t fd, int64_t delta) {
    if (fd <= 0 || fd > 16 || !g_sparse_h[fd - 1]) return -1;
    LARGE_INTEGER li; li.QuadPart = delta;
    return SetFilePointerEx(g_sparse_h[fd - 1], li, NULL, FILE_CURRENT) ? 0 : -1;
}
int32_t krun_sparse_close(int64_t fd, int64_t total_len) {
    if (fd <= 0 || fd > 16 || !g_sparse_h[fd - 1]) return -1;
    HANDLE h = g_sparse_h[fd - 1];
    LARGE_INTEGER li; li.QuadPart = total_len;
    SetFilePointerEx(h, li, NULL, FILE_BEGIN);
    BOOL ok = SetEndOfFile(h);
    CloseHandle(h);
    g_sparse_h[fd - 1] = NULL;
    return ok ? 0 : -1;
}

int32_t krun_sha256_file_hex(const uint8_t *path, uint8_t *hex_out) {
    wchar_t wp[1024];
    int wl = MultiByteToWideChar(CP_UTF8, 0, (const char *)path, -1, wp, 1024);
    if (wl <= 0) return -1;
    HANDLE hf = CreateFileW(wp, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, NULL, OPEN_EXISTING, FILE_FLAG_SEQUENTIAL_SCAN, NULL);
    if (hf == INVALID_HANDLE_VALUE) return -1;
    BCRYPT_ALG_HANDLE alg = NULL;
    BCRYPT_HASH_HANDLE hash = NULL;
    if (BCryptOpenAlgorithmProvider(&alg, BCRYPT_SHA256_ALGORITHM, NULL, 0) != 0) { CloseHandle(hf); return -1; }
    if (BCryptCreateHash(alg, &hash, NULL, 0, NULL, 0, 0) != 0) { BCryptCloseAlgorithmProvider(alg, 0); CloseHandle(hf); return -1; }
    uint8_t *buf = (uint8_t *)malloc(262144);
    int rc = -1;
    if (buf) {
        DWORD got = 0;
        BOOL ok = TRUE;
        while ((ok = ReadFile(hf, buf, 262144, &got, NULL)) && got > 0) {
            if (BCryptHashData(hash, buf, got, 0) != 0) { ok = FALSE; break; }
        }
        uint8_t dig[32];
        if (ok && BCryptFinishHash(hash, dig, 32, 0) == 0) {
            static const char hx[] = "0123456789abcdef";
            for (int i = 0; i < 32; i++) {
                hex_out[i * 2] = (uint8_t)hx[(dig[i] >> 4) & 0xf];
                hex_out[i * 2 + 1] = (uint8_t)hx[dig[i] & 0xf];
            }
            rc = 0;
        }
        free(buf);
    }
    BCryptDestroyHash(hash);
    BCryptCloseAlgorithmProvider(alg, 0);
    CloseHandle(hf);
    return rc;
}

int32_t krun_chmod_path(const uint8_t *path, uint32_t mode) {
    (void)path; (void)mode;
    return 0;
}
int32_t krun_symlink_path(const uint8_t *target, const uint8_t *linkpath) {
    wchar_t wt[1024], wl[1024];
    if (krun_utf8_to_wide_path(target, wt, 1024) <= 0 || krun_utf8_to_wide_path(linkpath, wl, 1024) <= 0) return -1;
    for (int i = 0; wt[i]; i++) if (wt[i] == L'/') wt[i] = L'\\';
    DWORD flags = 0x2; /* SYMBOLIC_LINK_FLAG_ALLOW_UNPRIVILEGED_CREATE */
    DWORD attr = GetFileAttributesW(wt);
    if (attr != INVALID_FILE_ATTRIBUTES && (attr & FILE_ATTRIBUTE_DIRECTORY)) flags |= 0x1;
    DeleteFileW(wl);
    return CreateSymbolicLinkW(wl, wt, flags) ? 0 : -1;
}
int32_t krun_link_path(const uint8_t *t, const uint8_t *l) {
    wchar_t wt[1024], wl[1024];
    if (krun_utf8_to_wide_path(t, wt, 1024) <= 0 || krun_utf8_to_wide_path(l, wl, 1024) <= 0) return -1;
    DeleteFileW(wl);
    return CreateHardLinkW(wl, wt, NULL) ? 0 : -1;
}
int32_t krun_lchown_path(const uint8_t *p, uint32_t u, uint32_t g) { (void)p;(void)u;(void)g; return 0; }
int64_t krun_file_size_bytes(const uint8_t *path) {
    wchar_t wp[1024];
    if (krun_utf8_to_wide_path(path, wp, 1024) <= 0) return 0;
    WIN32_FILE_ATTRIBUTE_DATA fad;
    if (!GetFileAttributesExW(wp, GetFileExInfoStandard, &fad)) return 0;
    return ((int64_t)fad.nFileSizeHigh << 32) | (int64_t)fad.nFileSizeLow;
}
typedef void (WINAPI *krun_gstp_fn)(LPFILETIME);
int32_t krun_timestamp_rfc3339_ns(uint8_t *out, int64_t cap) {
    if (!out || cap < 32) return -1;
    FILETIME ft;
    krun_gstp_fn pPrecise = (krun_gstp_fn)GetProcAddress(GetModuleHandleA("kernel32.dll"), "GetSystemTimePreciseAsFileTime");
    if (pPrecise) pPrecise(&ft);
    else GetSystemTimeAsFileTime(&ft);
    SYSTEMTIME st;
    FileTimeToSystemTime(&ft, &st);
    ULARGE_INTEGER uli;
    uli.LowPart = ft.dwLowDateTime;
    uli.HighPart = ft.dwHighDateTime;
    uint32_t ns = (uint32_t)((uli.QuadPart % 10000000ULL) * 100ULL);
    int n = snprintf((char *)out, (size_t)cap, "%04d-%02d-%02dT%02d:%02d:%02d.%09uZ",
                     st.wYear, st.wMonth, st.wDay, st.wHour, st.wMinute, st.wSecond, ns);
    return (n > 0 && n < cap) ? n : -1;
}
static int g_win_watch_fds[32] = {
    -1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,
    -1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1
};
typedef struct {
    int used;
    HANDLE h_proc;
    HANDLE h_job;
} KrunWinWorker;
#define KRUN_WIN_MAX_WORKERS 32
static KrunWinWorker g_win_workers[KRUN_WIN_MAX_WORKERS];

typedef struct {
    int used;
    HANDLE h_proc;
    HANDLE h_job;
    ULONGLONG deadline_ms;
} KrunWinReaper;
#define KRUN_WIN_MAX_REAPERS 32
static KrunWinReaper g_win_reapers[KRUN_WIN_MAX_REAPERS];

static void krun_win_reaper_poll(void) {
    ULONGLONG now = GetTickCount64();
    for (int i = 0; i < KRUN_WIN_MAX_REAPERS; i++) {
        KrunWinReaper *r = &g_win_reapers[i];
        if (!r->used) continue;
        if (!r->h_proc || WaitForSingleObject(r->h_proc, 0) == WAIT_OBJECT_0) {
            if (r->h_proc) CloseHandle(r->h_proc);
            if (r->h_job) CloseHandle(r->h_job);
            r->h_proc = NULL; r->h_job = NULL; r->used = 0;
        } else if (now >= r->deadline_ms) {
            if (r->h_job) TerminateJobObject(r->h_job, 137);
            TerminateProcess(r->h_proc, 137);
            WaitForSingleObject(r->h_proc, 200);
            CloseHandle(r->h_proc);
            if (r->h_job) CloseHandle(r->h_job);
            r->h_proc = NULL; r->h_job = NULL; r->used = 0;
        }
    }
}

static void krun_win_reaper_enqueue(HANDLE h_proc, HANDLE h_job) {
    if (!h_proc) { if (h_job) CloseHandle(h_job); return; }
    krun_win_reaper_poll();
    if (WaitForSingleObject(h_proc, 0) == WAIT_OBJECT_0) {
        CloseHandle(h_proc);
        if (h_job) CloseHandle(h_job);
        return;
    }
    int slot = -1;
    for (int i = 0; i < KRUN_WIN_MAX_REAPERS; i++) {
        if (!g_win_reapers[i].used) { slot = i; break; }
    }
    if (slot < 0) {
        /* Reaper pool saturated: drain oldest slot cleanly before reusing. */
        int oldest = 0;
        for (int i = 1; i < KRUN_WIN_MAX_REAPERS; i++) {
            if (g_win_reapers[i].deadline_ms < g_win_reapers[oldest].deadline_ms) oldest = i;
        }
        KrunWinReaper *o = &g_win_reapers[oldest];
        if (o->h_proc && WaitForSingleObject(o->h_proc, 5000) != WAIT_OBJECT_0) {
            if (o->h_job) TerminateJobObject(o->h_job, 137);
            TerminateProcess(o->h_proc, 137);
            WaitForSingleObject(o->h_proc, 200);
        }
        if (o->h_proc) CloseHandle(o->h_proc);
        if (o->h_job) CloseHandle(o->h_job);
        o->h_proc = NULL; o->h_job = NULL; o->used = 0;
        slot = oldest;
    }
    g_win_reapers[slot].used = 1;
    g_win_reapers[slot].h_proc = h_proc;
    g_win_reapers[slot].h_job = h_job;
    g_win_reapers[slot].deadline_ms = GetTickCount64() + 5000ULL;
}

void krun_broker_watch_fd(int32_t slot, int32_t fd) {
    if (slot >= 0 && slot < 32) g_win_watch_fds[slot] = fd;
}
static int win_watch_ready(void) {
    for (int w = 0; w < 32; w++) {
        int fd = g_win_watch_fds[w];
        if (fd < 0) continue;
        HANDLE h = (HANDLE)_get_osfhandle(fd);
        if (h == INVALID_HANDLE_VALUE || !h) return 1;
        DWORD avail = 0;
        if (!PeekNamedPipe(h, NULL, 0, NULL, &avail, NULL) || avail > 0) return 1;
    }
    return 0;
}
int32_t krun_broker_poll(int32_t stdin_fd, int32_t timeout_ms) {
    krun_win_reaper_poll();
    if (win_watch_ready()) return 2;
    int has_watch = 0;
    for (int w = 0; w < 32; w++) { if (g_win_watch_fds[w] >= 0) { has_watch = 1; break; } }
    HANDLE wait_hs[64];
    DWORD nh = 0;
    for (int i = 0; i < KRUN_MAX_SLOTS; i++) {
        KrunWinSlot *s = &g_wslots[i];
        if (!s->used || s->done) continue;
        DWORD avail = 0;
        if (s->h_out_r && PeekNamedPipe(s->h_out_r, NULL, 0, NULL, &avail, NULL) && avail > 0) return 2;
        if (s->h_err_r && PeekNamedPipe(s->h_err_r, NULL, 0, NULL, &avail, NULL) && avail > 0) return 2;
        if (s->h_proc) {
            if (WaitForSingleObject(s->h_proc, 0) == WAIT_OBJECT_0) return 2;
            if (nh < 63) wait_hs[nh++] = s->h_proc;
        }
    }
    KrunPollFd pfd = { stdin_fd, 1, 0 };
    if ((nh > 0 || has_watch) && timeout_ms >= 0) {
        if (krun_posix_poll(&pfd, 1, 0) > 0) return 1;
        if (nh > 0) {
            DWORD slice = (timeout_ms > 0) ? (DWORD)timeout_ms : 1;
            DWORD wr = WaitForMultipleObjects(nh, wait_hs, FALSE, slice);
            if (wr >= WAIT_OBJECT_0 && wr < WAIT_OBJECT_0 + nh) return 2;
            if (win_watch_ready()) return 2;
            return (krun_posix_poll(&pfd, 1, 0) > 0) ? 1 : 0;
        }
        int waited = 0;
        int spins = 0;
        for (;;) {
            if (win_watch_ready()) return 2;
            if (krun_posix_poll(&pfd, 1, 0) > 0) return 1;
            if (waited >= timeout_ms) return 0;
            if (spins < 8) { SwitchToThread(); spins++; continue; }
            Sleep(1);
            waited += 1;
        }
    }
    return krun_posix_poll(&pfd, 1, timeout_ms);
}
int32_t krun_copy_file_cow(const uint8_t *src, const uint8_t *dst, uint32_t mode) {
    (void)mode;
    wchar_t ws[1024], wd[1024];
    if (krun_utf8_to_wide_path(src, ws, 1024) <= 0 || krun_utf8_to_wide_path(dst, wd, 1024) <= 0) return -1;
    return CopyFileW(ws, wd, FALSE) ? 0 : -1;
}
int32_t krun_sup_wake_init(void) { return 0; }
int32_t krun_sup_enable_term_wake(void) { return 0; }
int32_t krun_sup_term_requested(void) { return 0; }
int32_t krun_proc_wait_io(int64_t id, int32_t timeout_ms) {
    if (timeout_ms <= 0) return 0;
    if (id > 0 && id <= KRUN_MAX_SLOTS) {
        KrunWinSlot *s = &g_wslots[id - 1];
        if (s->used) {
            if (s->done) return 1;
            DWORD avail = 0;
            if (s->h_out_r && PeekNamedPipe(s->h_out_r, NULL, 0, NULL, &avail, NULL) && avail > 0) return 1;
            if (s->h_err_r && PeekNamedPipe(s->h_err_r, NULL, 0, NULL, &avail, NULL) && avail > 0) return 1;
            if (s->h_proc) {
                DWORD slice = (timeout_ms > 10) ? 10 : (DWORD)timeout_ms;
                DWORD wr = WaitForSingleObject(s->h_proc, slice);
                if (wr == WAIT_OBJECT_0) return 1;
                if (s->h_out_r && PeekNamedPipe(s->h_out_r, NULL, 0, NULL, &avail, NULL) && avail > 0) return 1;
                if (s->h_err_r && PeekNamedPipe(s->h_err_r, NULL, 0, NULL, &avail, NULL) && avail > 0) return 1;
                return 0;
            }
        }
    }
    Sleep((DWORD)timeout_ms);
    return 0;
}
int32_t krun_proc_pid(int64_t id) {
    if(id<1||id>KRUN_MAX_SLOTS||!g_wslots[id-1].used)return -1;
    DWORD pid=GetProcessId(g_wslots[id-1].h_proc);
    return pid?(int32_t)pid:-1;
}
int32_t krun_sup_detach(void) { return -1; }
int32_t krun_sup_mux_poll(int32_t listen_fd, int32_t timeout_ms) { (void)listen_fd; (void)timeout_ms; return 0; }
int32_t krun_proc_wait_io_fd(int64_t id, int32_t extra_fd, int32_t timeout_ms) {
    (void)extra_fd;
    return krun_proc_wait_io(id, timeout_ms) ? 2 : 0;
}
static int32_t krun_worker_spawn_impl(const uint8_t *knix_bin, int wait_hello, int32_t *in_w_out, int32_t *out_r_out, int32_t *pid_out) {
    if (!knix_bin || !in_w_out || !out_r_out || !pid_out) return -1;
    *in_w_out = -1; *out_r_out = -1; *pid_out = -1;
    ensure_binary_stdio();
    krun_win_reaper_poll();
    int wslot = -1;
    for (int i = 0; i < KRUN_WIN_MAX_WORKERS; i++) {
        if (!g_win_workers[i].used) { wslot = i; break; }
    }
    if (wslot < 0) return -1;
    wchar_t wbin[1024];
    if (krun_utf8_to_wide_path(knix_bin, wbin, 1024) <= 0) return -1;
    wchar_t cmdline[1100];
    int n = _snwprintf(cmdline, 1100, L"\"%ls\" worker", wbin);
    if (n <= 0 || n >= 1100) return -1;
    SECURITY_ATTRIBUTES sa = { sizeof(sa), NULL, TRUE };
    HANDLE in_r = NULL, in_w = NULL, out_r = NULL, out_w = NULL;
    if (!CreatePipe(&in_r, &in_w, &sa, 65536) || !CreatePipe(&out_r, &out_w, &sa, 65536)) {
        if (in_r) CloseHandle(in_r); if (in_w) CloseHandle(in_w);
        if (out_r) CloseHandle(out_r); if (out_w) CloseHandle(out_w);
        return -1;
    }
    SetHandleInformation(in_w, HANDLE_FLAG_INHERIT, 0);
    SetHandleInformation(out_r, HANDLE_FLAG_INHERIT, 0);
    HANDLE err_w = CreateFileW(L"NUL", GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE, &sa, OPEN_EXISTING, 0, NULL);
    HANDLE h_job = CreateJobObjectW(NULL, NULL);
    if (h_job) {
        JOBOBJECT_EXTENDED_LIMIT_INFORMATION jeli;
        memset(&jeli, 0, sizeof(jeli));
        jeli.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
        SetInformationJobObject(h_job, JobObjectExtendedLimitInformation, &jeli, sizeof(jeli));
        JOBOBJECT_BASIC_UI_RESTRICTIONS uir;
        uir.UIRestrictionsClass = JOB_OBJECT_UILIMIT_DESKTOP | JOB_OBJECT_UILIMIT_DISPLAYSETTINGS
                                | JOB_OBJECT_UILIMIT_EXITWINDOWS | JOB_OBJECT_UILIMIT_GLOBALATOMS
                                | JOB_OBJECT_UILIMIT_READCLIPBOARD | JOB_OBJECT_UILIMIT_SYSTEMPARAMETERS
                                | JOB_OBJECT_UILIMIT_WRITECLIPBOARD;
        SetInformationJobObject(h_job, JobObjectBasicUIRestrictions, &uir, sizeof(uir));
    }
    STARTUPINFOW si;
    memset(&si, 0, sizeof(si));
    si.cb = sizeof(si);
    si.dwFlags = STARTF_USESTDHANDLES;
    si.hStdInput = in_r;
    si.hStdOutput = out_w;
    si.hStdError = err_w;
    PROCESS_INFORMATION pi;
    memset(&pi, 0, sizeof(pi));
    DWORD flags = CREATE_NO_WINDOW | CREATE_SUSPENDED;
    BOOL ok = FALSE;
    HANDLE h_tok = NULL, h_restr = NULL;
    if (OpenProcessToken(GetCurrentProcess(), TOKEN_DUPLICATE | TOKEN_ASSIGN_PRIMARY | TOKEN_QUERY, &h_tok)) {
        if (CreateRestrictedToken(h_tok, DISABLE_MAX_PRIVILEGE, 0, NULL, 0, NULL, 0, NULL, &h_restr)) {
            ok = CreateProcessAsUserW(h_restr, NULL, cmdline, NULL, NULL, TRUE, flags, NULL, NULL, &si, &pi);
            CloseHandle(h_restr);
        }
        CloseHandle(h_tok);
    }
    if (!ok) ok = CreateProcessW(NULL, cmdline, NULL, NULL, TRUE, flags, NULL, NULL, &si, &pi);
    CloseHandle(in_r); CloseHandle(out_w);
    if (err_w != INVALID_HANDLE_VALUE) CloseHandle(err_w);
    if (!ok) {
        CloseHandle(in_w); CloseHandle(out_r);
        if (h_job) CloseHandle(h_job);
        return -1;
    }
    if (h_job) AssignProcessToJobObject(h_job, pi.hProcess);
    ResumeThread(pi.hThread);
    CloseHandle(pi.hThread);
    if (wait_hello) {
        uint8_t hello[7];
        int got = 0;
        ULONGLONG deadline = GetTickCount64() + 10000ULL;
        while (got < 7) {
            DWORD avail = 0;
            if (!PeekNamedPipe(out_r, NULL, 0, NULL, &avail, NULL)) { got = -1; break; }
            if (avail > 0) {
                DWORD r = 0;
                DWORD want = (DWORD)(7 - got);
                if (avail < want) want = avail;
                if (!ReadFile(out_r, hello + got, want, &r, NULL) || r == 0) { got = -1; break; }
                got += (int)r;
                continue;
            }
            if (WaitForSingleObject(pi.hProcess, 0) == WAIT_OBJECT_0 || GetTickCount64() >= deadline) { got = -1; break; }
            Sleep(1);
        }
        if (got != 7 || memcmp(hello, "KNIXW1\n", 7) != 0) {
            CloseHandle(in_w); CloseHandle(out_r);
            krun_win_reaper_enqueue(pi.hProcess, h_job);
            return -1;
        }
    }
    int fd_in = _open_osfhandle((intptr_t)in_w, _O_WRONLY | _O_BINARY);
    int fd_out = _open_osfhandle((intptr_t)out_r, _O_RDONLY | _O_BINARY);
    if (fd_in < 0 || fd_out < 0) {
        if (fd_in >= 0) _close(fd_in); else CloseHandle(in_w);
        if (fd_out >= 0) _close(fd_out); else CloseHandle(out_r);
        krun_win_reaper_enqueue(pi.hProcess, h_job);
        return -1;
    }
    g_win_workers[wslot].used = 1;
    g_win_workers[wslot].h_proc = pi.hProcess;
    g_win_workers[wslot].h_job = h_job;
    *in_w_out = (int32_t)fd_in;
    *out_r_out = (int32_t)fd_out;
    *pid_out = (int32_t)(wslot + 1);
    return 0;
}
int32_t krun_worker_spawn(const uint8_t *knix_bin, const uint8_t *env_nul, int64_t env_len, int32_t *in_w_out, int32_t *out_r_out, int32_t *pid_out) {
    (void)env_nul; (void)env_len;
    return krun_worker_spawn_impl(knix_bin, 1, in_w_out, out_r_out, pid_out);
}
int32_t krun_worker_spawn_async(const uint8_t *knix_bin, const uint8_t *env_nul, int64_t env_len, int32_t *in_w_out, int32_t *out_r_out, int32_t *pid_out) {
    (void)env_nul; (void)env_len;
    return krun_worker_spawn_impl(knix_bin, 0, in_w_out, out_r_out, pid_out);
}
void krun_worker_close(int32_t pid, int32_t in_w, int32_t out_r) {
    if (in_w >= 0) _close(in_w);
    if (out_r >= 0) _close(out_r);
    if (pid > 0 && pid <= KRUN_WIN_MAX_WORKERS) {
        KrunWinWorker *w = &g_win_workers[pid - 1];
        if (w->used) {
            HANDLE hp = w->h_proc;
            HANDLE hj = w->h_job;
            w->h_proc = NULL; w->h_job = NULL; w->used = 0;
            krun_win_reaper_enqueue(hp, hj);
        }
    }
}
void krun_worker_drain_all(void) {
    ULONGLONG limit = GetTickCount64() + 5000ULL;
    for (;;) {
        HANDLE hs[KRUN_WIN_MAX_REAPERS];
        DWORD n = 0;
        for (int i = 0; i < KRUN_WIN_MAX_REAPERS; i++) {
            KrunWinReaper *r = &g_win_reapers[i];
            if (!r->used) continue;
            if (!r->h_proc || WaitForSingleObject(r->h_proc, 0) == WAIT_OBJECT_0) {
                if (r->h_proc) CloseHandle(r->h_proc);
                if (r->h_job) CloseHandle(r->h_job);
                r->h_proc = NULL; r->h_job = NULL; r->used = 0;
            } else {
                hs[n++] = r->h_proc;
            }
        }
        if (n == 0) break;
        ULONGLONG now = GetTickCount64();
        if (now >= limit) {
            for (int i = 0; i < KRUN_WIN_MAX_REAPERS; i++) {
                KrunWinReaper *r = &g_win_reapers[i];
                if (!r->used) continue;
                if (r->h_job) TerminateJobObject(r->h_job, 137);
                if (r->h_proc) {
                    TerminateProcess(r->h_proc, 137);
                    WaitForSingleObject(r->h_proc, 200);
                    CloseHandle(r->h_proc);
                }
                if (r->h_job) CloseHandle(r->h_job);
                r->h_proc = NULL; r->h_job = NULL; r->used = 0;
            }
            break;
        }
        DWORD rem = (DWORD)(limit - now);
        WaitForMultipleObjects(n, hs, FALSE, rem);
    }
}
static int kru_private_directory(const wchar_t *path,PSID user) {
    DWORD attr=GetFileAttributesW(path);
    if(attr==INVALID_FILE_ATTRIBUTES || !(attr&FILE_ATTRIBUTE_DIRECTORY) ||
       (attr&FILE_ATTRIBUTE_REPARSE_POINT))return 0;
    union { SECURITY_DESCRIPTOR sd; BYTE raw[4096]; } storage;
    DWORD used=0;
    if(!GetFileSecurityW(path,OWNER_SECURITY_INFORMATION|DACL_SECURITY_INFORMATION,&storage.sd,
                         sizeof(storage),&used))return 0;
    PSID owner=NULL;
    PACL acl=NULL;
    BOOL present=FALSE,def=FALSE;
    void *ptr=NULL;
    if(!GetSecurityDescriptorOwner(&storage.sd,&owner,&def)||!owner||!EqualSid(owner,user)||
       !GetSecurityDescriptorDacl(&storage.sd,&present,&acl,&def)||!present||!acl||
       acl->AceCount!=1||!GetAce(acl,0,&ptr))return 0;
    ACCESS_ALLOWED_ACE *entry=(ACCESS_ALLOWED_ACE *)ptr;
    return entry->Header.AceType==ACCESS_ALLOWED_ACE_TYPE && EqualSid(&entry->SidStart,user);
}
int32_t krun_pod_dir(const uint8_t *raw,int32_t action) {
    const char *p=(const char *)raw;
    const char *hex="0123456789abcdef";
    if(!p||action<0||action>2||strlen(p)!=79||strncmp(p,"/tmp/knix-pod-",14)||
       strspn(p+14,hex)!=24||p[38]!='/'||strspn(p+39,hex)!=40)return -1;
    union { TOKEN_USER sid; uint8_t data[512]; } token;
    union { ACL acl; uint8_t data[1024]; } permissions;
    if(!kru_owner(GetCurrentProcess(),token.data))return -1;
    PSID user=token.sid.User.Sid;
    SECURITY_DESCRIPTOR sd;
    SECURITY_ATTRIBUTES sa={sizeof(sa),&sd,FALSE};
    if(!InitializeSecurityDescriptor(&sd,SECURITY_DESCRIPTOR_REVISION) ||
       !SetSecurityDescriptorOwner(&sd,user,FALSE) ||
       !InitializeAcl(&permissions.acl,sizeof(permissions),ACL_REVISION) ||
       !AddAccessAllowedAceEx(&permissions.acl,ACL_REVISION,CONTAINER_INHERIT_ACE|OBJECT_INHERIT_ACE,FILE_ALL_ACCESS,user) ||
       !SetSecurityDescriptorDacl(&sd,TRUE,&permissions.acl,FALSE) ||
       !SetSecurityDescriptorControl(&sd,SE_DACL_PROTECTED,SE_DACL_PROTECTED))return -1;
    wchar_t root[512],dir[512],ip[512];
    DWORD n=GetTempPathW(380,root);
    if(!n||n>=380)return -1;
    /* The portable path is /tmp/knix-pod-<network>/<route>. Windows
       AF_UNIX permits at most 108 bytes, so use a compact k root while
       retaining the route IP symlink and ownership checks. */
    root[n++] = L'k';
    for(int j=0;j<24;j++) root[n+j]=(wchar_t)(unsigned char)p[14+j];
    n+=24; root[n]=0;
    if(action==1&&!CreateDirectoryW(root,&sa)&&GetLastError()!=ERROR_ALREADY_EXISTS)return -1;
    if(action==2&&GetFileAttributesW(root)==INVALID_FILE_ATTRIBUTES&&GetLastError()==ERROR_FILE_NOT_FOUND)return 0;
    if(!kru_private_directory(root,user))return -1;
    wcscpy(dir,root);dir[n++]=92;
    for(int j=0;j<=40;j++)dir[n+j]=p[39+j];
    wcscpy(ip,dir);ip[n+8]=0;
    if(action==1){
        if(!CreateDirectoryW(dir,&sa)||!kru_private_directory(dir,user))return -1;
        if(!CreateSymbolicLinkW(ip,dir+n,SYMBOLIC_LINK_FLAG_DIRECTORY|2)){
            RemoveDirectoryW(dir);RemoveDirectoryW(root);return -1;
        }
        return 0;
    }
    uint8_t path[2048],target[48];
    if(!WideCharToMultiByte(CP_UTF8,WC_ERR_INVALID_CHARS,ip,-1,(char *)path,sizeof(path),NULL,NULL))return -1;
    int len=krun_win_read_link(path,target,sizeof(target));
    int owned=len==40 && memcmp(target,p+39,40)==0;
    if(!action)return (owned && kru_private_directory(dir,user))?0:-1;
    if(len<0 && (GetFileAttributesW(ip)!=INVALID_FILE_ATTRIBUTES || GetLastError()!=ERROR_FILE_NOT_FOUND))return -1;
    if(owned&&!RemoveDirectoryW(ip))return -1;
    if(GetFileAttributesW(dir)!=INVALID_FILE_ATTRIBUTES){
        if(!kru_private_directory(dir,user)||!RemoveDirectoryW(dir))return -1;
    }else if(GetLastError()!=ERROR_FILE_NOT_FOUND)return -1;
    return RemoveDirectoryW(root)||GetLastError()==ERROR_DIR_NOT_EMPTY?0:-1;
}

/* Windows CRI streaming uses a loopback listener plus an AF_UNIX route
   endpoint. Keep the listener in the same KRU descriptor table as CRI's
   other sockets so the K poll bridge can drain it. */
int32_t krun_tcp_listen(const uint8_t *bind_ip, int32_t port, int32_t *actual_port_out) {
    if (port < 0 || port > 65535 || !kru_init()) return -22;
    SOCKET s = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (s == INVALID_SOCKET) return -WSAGetLastError();
    int one = 1;
    setsockopt(s, SOL_SOCKET, SO_REUSEADDR, (const char *)&one, sizeof(one));
    struct sockaddr_in sa; memset(&sa, 0, sizeof(sa));
    sa.sin_family = AF_INET; sa.sin_port = htons((u_short)port);
    const char *ip = (bind_ip && bind_ip[0]) ? (const char *)bind_ip : "127.0.0.1";
    if (inet_pton(AF_INET, ip, &sa.sin_addr) != 1 || bind(s, (struct sockaddr *)&sa, sizeof(sa)) != 0 || listen(s, 128) != 0) {
        int e = WSAGetLastError(); closesocket(s); return -e;
    }
    if (actual_port_out) {
        int n = sizeof(sa);
        if (getsockname(s, (struct sockaddr *)&sa, &n) == 0) *actual_port_out = (int32_t)ntohs(sa.sin_port);
    }
    return kru_insert(s);
}

int32_t krun_tcp_connect(const uint8_t *ip, int32_t port) {
    if (!ip || port <= 0 || port > 65535 || !kru_init()) return -22;
    SOCKET s = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (s == INVALID_SOCKET) return -WSAGetLastError();
    DWORD ms = 5000;
    setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, (const char *)&ms, sizeof(ms));
    setsockopt(s, SOL_SOCKET, SO_SNDTIMEO, (const char *)&ms, sizeof(ms));
    struct sockaddr_in sa; memset(&sa, 0, sizeof(sa));
    sa.sin_family = AF_INET; sa.sin_port = htons((u_short)port);
    if (inet_pton(AF_INET, (const char *)ip, &sa.sin_addr) != 1 || connect(s, (struct sockaddr *)&sa, sizeof(sa)) != 0) {
        int e = WSAGetLastError(); closesocket(s); return -e;
    }
    return kru_insert(s);
}

typedef struct {
    volatile LONG running;
    SOCKET listen_fd;
    HANDLE thread;
    int32_t upstream_port;
} KrunApiBridge;
static KrunApiBridge g_api_bridge = { 0, INVALID_SOCKET, NULL, 0 };

static int kru_send_all(SOCKET s, const uint8_t *buf, int n) {
    int off = 0;
    while (off < n) {
        int w = send(s, (const char *)buf + off, n - off, 0);
        if (w <= 0) return 0;
        off += w;
    }
    return 1;
}
typedef struct { SOCKET client; int32_t upstream_port; } KrunApiConn;
static DWORD WINAPI krun_api_conn_worker(LPVOID arg) {
    KrunApiConn *ctx = (KrunApiConn *)arg;
    SOCKET cfd = ctx->client; int port = ctx->upstream_port; free(ctx);
    SOCKET ufd = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (ufd == INVALID_SOCKET) { closesocket(cfd); return 0; }
    struct sockaddr_in sa; memset(&sa, 0, sizeof(sa));
    sa.sin_family = AF_INET; sa.sin_port = htons((u_short)port); sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    if (connect(ufd, (struct sockaddr *)&sa, sizeof(sa)) != 0) { closesocket(ufd); closesocket(cfd); return 0; }
    uint8_t buf[16384]; int c_eof = 0, u_eof = 0;
    while (!c_eof || !u_eof) {
        fd_set rs; FD_ZERO(&rs); if (!c_eof) FD_SET(cfd, &rs); if (!u_eof) FD_SET(ufd, &rs);
        struct timeval tv = { 60, 0 };
        int rc = select(0, &rs, NULL, NULL, &tv); if (rc <= 0) break;
        if (!c_eof && FD_ISSET(cfd, &rs)) {
            int n = recv(cfd, (char *)buf, sizeof(buf), 0);
            if (n <= 0) { c_eof = 1; shutdown(ufd, SD_SEND); }
            else if (!kru_send_all(ufd, buf, n)) { c_eof = u_eof = 1; }
        }
        if (!u_eof && FD_ISSET(ufd, &rs)) {
            int n = recv(ufd, (char *)buf, sizeof(buf), 0);
            if (n <= 0) { u_eof = 1; shutdown(cfd, SD_SEND); }
            else if (!kru_send_all(cfd, buf, n)) { c_eof = u_eof = 1; }
        }
    }
    closesocket(ufd); closesocket(cfd); return 0;
}

static DWORD WINAPI krun_api_accept_loop(LPVOID unused) {
    (void)unused;
    while (InterlockedCompareExchange(&g_api_bridge.running, 0, 0)) {
        fd_set rs; FD_ZERO(&rs); FD_SET(g_api_bridge.listen_fd, &rs);
        struct timeval tv = { 0, 200000 };
        int rc = select(0, &rs, NULL, NULL, &tv);
        if (!InterlockedCompareExchange(&g_api_bridge.running, 0, 0)) break;
        if (rc <= 0 || !FD_ISSET(g_api_bridge.listen_fd, &rs)) continue;
        SOCKET cfd = accept(g_api_bridge.listen_fd, NULL, NULL);
        if (cfd == INVALID_SOCKET) continue;
        KrunApiConn *ctx = (KrunApiConn *)calloc(1, sizeof(*ctx));
        if (!ctx) { closesocket(cfd); continue; }
        ctx->client = cfd; ctx->upstream_port = g_api_bridge.upstream_port;
        HANDLE h = CreateThread(NULL, 0, krun_api_conn_worker, ctx, 0, NULL);
        if (!h) { free(ctx); closesocket(cfd); continue; }
        CloseHandle(h);
    }
    return 0;
}

int32_t krun_api_start(const uint8_t *dir, int32_t port) {
    if (g_api_bridge.thread || !dir || port <= 0 || port > 65535 || strlen((const char *)dir) != 79 || !kru_init()) return -1;
    if (krun_pod_dir(dir, 0) != 0) return -1;
    char path[128];
    if (snprintf(path, sizeof(path), "%s/t443", (const char *)dir) <= 0) return -1;
    uint8_t raw[128]; size_t plen = strlen(path);
    if (plen + 3 > sizeof(raw)) return -1;
    raw[0] = AF_UNIX; raw[1] = 0; memcpy(raw + 2, path, plen + 1);
    SOCKADDR_UN sa;
    if (!kru_address(raw, (uint32_t)(plen + 3), &sa)) return -1;
    SOCKET lfd = socket(AF_UNIX, SOCK_STREAM, 0);
    if (lfd == INVALID_SOCKET) return -WSAGetLastError();
    DeleteFileA(sa.sun_path);
    if (bind(lfd, (struct sockaddr *)&sa, sizeof(sa)) != 0 || listen(lfd, 32) != 0) {
        int e = WSAGetLastError(); closesocket(lfd); return -e;
    }
    g_api_bridge.listen_fd = lfd;
    g_api_bridge.upstream_port = port;
    g_api_bridge.running = 1;
    g_api_bridge.thread = CreateThread(NULL, 0, krun_api_accept_loop, NULL, 0, NULL);
    if (!g_api_bridge.thread) { g_api_bridge.running = 0; closesocket(lfd); g_api_bridge.listen_fd = INVALID_SOCKET; return -1; }
    return 0;
}
int32_t krun_api_stop(void) {
    if (!g_api_bridge.thread) return 0;
    g_api_bridge.running = 0; closesocket(g_api_bridge.listen_fd);
    WaitForSingleObject(g_api_bridge.thread, 5000); CloseHandle(g_api_bridge.thread);
    g_api_bridge.thread = NULL; g_api_bridge.listen_fd = INVALID_SOCKET; return 0;
}

int64_t krun_tcp_proxy_start(const uint8_t *a, int32_t b, const uint8_t *c, int32_t d) { (void)a;(void)b;(void)c;(void)d; return -38; }
int32_t krun_tcp_proxy_stop(int64_t h) { (void)h; return 0; }
int64_t krun_udp_proxy_start(const uint8_t *a, int32_t b, const uint8_t *c, int32_t d) { (void)a;(void)b;(void)c;(void)d; return -38; }
int32_t krun_dns_start(const uint8_t *d,int32_t p) { (void)d;(void)p;return -38; }
int32_t krun_dns_stop(void) { return -38; }
int64_t krun_vip_bridge_start(const uint8_t *d,int32_t vp,const uint8_t *hi,int32_t hp,int32_t fl) { (void)d;(void)vp;(void)hi;(void)hp;(void)fl;return -38; }
int32_t krun_vip_bridge_stop(int64_t h) { (void)h;return 0; }
int32_t krun_pod_dial_start(const uint8_t *p) { (void)p;return -38; }
int32_t krun_pod_dial_stop(void) { return 0; }
int32_t krun_udp_proxy_stop(int64_t h) { (void)h; return 0; }
int32_t krun_getuid(void) { return 0; }
void krun_fast_exit(int32_t code) { _exit(code); }
int32_t krun_random_hex(uint8_t *out, int64_t hex_len) {
    if (!out || hex_len <= 0 || (hex_len & 1) != 0 || hex_len > 256) return -22;
    uint8_t raw[128];
    if (BCryptGenRandom(NULL, raw, (ULONG)(hex_len / 2), BCRYPT_USE_SYSTEM_PREFERRED_RNG) != 0) return -5;
    static const char hx[] = "0123456789abcdef";
    for (int64_t i = 0; i < hex_len / 2; i++) {
        out[i * 2] = (uint8_t)hx[(raw[i] >> 4) & 0x0f];
        out[i * 2 + 1] = (uint8_t)hx[raw[i] & 0x0f];
    }
    return 0;
}
int32_t krun_async_fork_pipe(int32_t k, int32_t *a, int32_t *b) { (void)k; if(a)*a=-1; if(b)*b=-1; return -38; }
int32_t krun_waitpid_nonblock(int32_t a, int32_t *b) { (void)a; if(b)*b=0; return -38; }
""");
}
