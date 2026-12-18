import std;
import os;

fn emit_unix_shim() {
    write_stdout("""
#if defined(__linux__)
#define _GNU_SOURCE
#endif
#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <errno.h>
#include <fcntl.h>
#include <unistd.h>
#include <signal.h>
#include <poll.h>
#include <dirent.h>
#include <termios.h>
#include <sys/types.h>
#include <sys/stat.h>
#include <sys/file.h>
#include <sys/wait.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <sys/statvfs.h>
#include <sys/ioctl.h>
#include <sys/resource.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <pthread.h>
#include <time.h>
#if defined(__APPLE__)
#include <mach/mach.h>
#include <libproc.h>
#include <sys/clonefile.h>
#include <CommonCrypto/CommonDigest.h>
extern int sandbox_init(const char *profile, uint64_t flags, char **errorbuf);
extern void sandbox_free_error(char *errorbuf);
#elif defined(__linux__)
#include <sys/prctl.h>
#include <sys/mount.h>
#include <sys/syscall.h>
#include <sched.h>
#include <grp.h>
#include <net/if.h>
#include <linux/capability.h>
#include <linux/filter.h>
#include <linux/seccomp.h>
#include <linux/audit.h>
#include <dlfcn.h>
#include <stddef.h>
#endif

int64_t krun_posix_read(int32_t fd, uint8_t *buf, uint64_t count) { return (int64_t)read(fd, buf, (size_t)count); }
int64_t krun_posix_write(int32_t fd, const uint8_t *buf, uint64_t count) { return (int64_t)write(fd, buf, (size_t)count); }
int32_t krun_posix_close(int32_t fd) { return close(fd); }
int32_t krun_posix_socket(int32_t d, int32_t t, int32_t p) {
    int fd = socket(d, t, p);
    if (fd >= 0) {
        int fl = fcntl(fd, F_GETFD);
        if (fl >= 0) fcntl(fd, F_SETFD, fl | FD_CLOEXEC);
    }
    return fd;
}
int32_t krun_posix_bind(int32_t f, const uint8_t *a, uint32_t l) { return bind(f, (const struct sockaddr *)a, (socklen_t)l); }
int32_t krun_posix_listen(int32_t f, int32_t b) { return listen(f, b); }
int32_t krun_posix_accept(int32_t f, uint64_t a, uint64_t l) {
    int fd = accept(f, (struct sockaddr *)(uintptr_t)a, (socklen_t *)(uintptr_t)l);
    if (fd < 0) return -1;
    // Darwin inherits the nonblocking listener flag. The connection uses timed reads.
    int fl = fcntl(fd, F_GETFL);
    if (fl < 0 || fcntl(fd, F_SETFL, fl & ~O_NONBLOCK) < 0 ||
        fcntl(fd, F_SETFD, FD_CLOEXEC) < 0) {
        close(fd);
        return -1;
    }
    return fd;
}
int32_t krun_posix_connect(int32_t f, const uint8_t *a, uint32_t l) { return connect(f, (const struct sockaddr *)a, (socklen_t)l); }
int32_t krun_parent_pid(void) { return (int32_t)getppid(); }
// K proc_kill signals both the group and its leader. A managed gateway
// must finish its cleanup even when both SIGTERMs arrive separately.
static volatile sig_atomic_t cri_stop_requested;
static int g_supervisor;
static void cri_stop(int sig) { (void)sig; cri_stop_requested = 1; }
int32_t krun_cri_install_stop(void) {
    struct sigaction sa = {0};
    sa.sa_handler = cri_stop;
    sigemptyset(&sa.sa_mask);
    cri_stop_requested = 0;
    return sigaction(SIGTERM, &sa, NULL);
}
int32_t krun_cri_stopping(void) { return cri_stop_requested != 0; }
// Process-scoped record locks are released on death and never pass to forked workers.
int32_t krun_cri_lock(const uint8_t *path) {
    int fd = open((const char *)path, O_WRONLY | O_CREAT | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK, 0600);
    if (fd < 0) return -1;
    struct stat st;
    struct flock lk = {0};
    lk.l_type = F_WRLCK;
    lk.l_whence = SEEK_SET;
    if (fstat(fd,&st) || !S_ISREG(st.st_mode) || st.st_uid != geteuid() ||
        st.st_nlink != 1 || fcntl(fd,F_SETLK,&lk)) { close(fd); return -1; }
    return fd;
}
// Only remove an abandoned socket owned by this user. A busy listener, a
// permission failure or an unexpected filesystem entry must survive startup.
int32_t krun_cri_prepare_socket(const uint8_t *raw) {
    const char *path = (const char *)raw;
    struct sockaddr_un sa = {0};
    struct stat st, now;
    if (strlen(path) >= sizeof(sa.sun_path)) return -1;
    if (lstat(path,&st)) return errno == ENOENT ? 0 : -1;
    if (!S_ISSOCK(st.st_mode) || st.st_uid != geteuid()) return -1;
    int fd = socket(AF_UNIX,SOCK_STREAM,0);
    if (fd < 0) return -1;
    sa.sun_family = AF_UNIX;
    memcpy(sa.sun_path,path,strlen(path)+1);
    int stale = fcntl(fd,F_SETFL,O_NONBLOCK)==0 &&
        connect(fd,(struct sockaddr *)&sa,sizeof(sa))<0 && errno==ECONNREFUSED;
    close(fd);
    if (!stale || lstat(path,&now) || st.st_ino != now.st_ino || st.st_dev != now.st_dev) return -1;
    return unlink(path);
}
int32_t krun_posix_kill(int32_t p, int32_t s) { return kill((pid_t)p, s); }
int32_t krun_posix_unlink(const uint8_t *p) { return unlink((const char *)p); }
int32_t krun_posix_rename(const uint8_t *o, const uint8_t *n) { return rename((const char *)o, (const char *)n); }
static void krun_reset_child_lifecycle(pid_t parent_pid);
int32_t krun_posix_fork(void) {
    pid_t parent_pid = getpid();
    pid_t pid = fork();
    if (pid == 0) krun_reset_child_lifecycle(parent_pid);
    return (int32_t)pid;
}
int32_t krun_posix_setsid(void) { return (int32_t)setsid(); }
int32_t krun_posix_waitpid(int32_t p, int32_t *st, int32_t opt) {
    int s = 0;
    pid_t r = waitpid((pid_t)p, &s, opt);
    if (st) *st = s;
    return (int32_t)r;
}
int32_t krun_posix_poll(void *fds, uint32_t nfds, int32_t tmo) {
    return poll((struct pollfd *)fds, (nfds_t)nfds, tmo);
}

static void krun_set_nb_cloexec(int fd) {
    if (fd < 0) return;
    int fl = fcntl(fd, F_GETFL);
    if (fl >= 0) fcntl(fd, F_SETFL, fl | O_NONBLOCK);
    int fdfl = fcntl(fd, F_GETFD);
    if (fdfl >= 0) fcntl(fd, F_SETFD, fdfl | FD_CLOEXEC);
}

/* Broker fate-sharing: catch SIGTERM/SIGINT/SIGHUP so cleanup_broker runs, and
   pair with PR_SET_PDEATHSIG (Linux) or a pipe-bound reaper (Darwin) so even an
   uncatchable SIGKILL of krun-vm terminates all isolated guest process groups. */
static volatile sig_atomic_t g_broker_stop = 0;
static int g_broker_lifecycle = 0;
static int g_broker_wake[2] = {-1, -1};
#if defined(__APPLE__)
typedef struct { int32_t op; int32_t pgid; } KrunReaperMsg;
static int g_reaper_wfd = -1;
static pid_t g_reaper_pid = -1;
#define KRUN_REAPER_MAX 256

static void krun_reaper_send(int32_t op, int32_t pgid) {
    if (g_reaper_wfd < 0 || pgid <= 1) return;
    KrunReaperMsg msg = { op, pgid };
    const uint8_t *p = (const uint8_t *)&msg;
    size_t off = 0;
    while (off < sizeof(msg)) {
        ssize_t w = write(g_reaper_wfd, p + off, sizeof(msg) - off);
        if (w > 0) { off += (size_t)w; continue; }
        if (w < 0 && errno == EINTR) continue;
        break;
    }
}

static void krun_reaper_loop(int rfd) {
    pid_t tracked[KRUN_REAPER_MAX];
    int count = 0;
    for (;;) {
        KrunReaperMsg msg;
        uint8_t *p = (uint8_t *)&msg;
        size_t off = 0;
        while (off < sizeof(msg)) {
            ssize_t r = read(rfd, p + off, sizeof(msg) - off);
            if (r > 0) { off += (size_t)r; continue; }
            if (r < 0 && errno == EINTR) continue;
            goto reap;
        }
        if (msg.pgid <= 1) continue;
        if (msg.op == 1) {
            int found = 0;
            for (int i = 0; i < count; i++) {
                if (tracked[i] == (pid_t)msg.pgid) { found = 1; break; }
            }
            if (!found && count < KRUN_REAPER_MAX) tracked[count++] = (pid_t)msg.pgid;
        } else if (msg.op == 2) {
            for (int i = 0; i < count; i++) {
                if (tracked[i] == (pid_t)msg.pgid) {
                    tracked[i] = tracked[--count];
                    break;
                }
            }
        }
    }
reap:
    for (int i = 0; i < count; i++) {
        if (tracked[i] > 1) {
            kill(-tracked[i], SIGKILL);
            kill(tracked[i], SIGKILL);
        }
    }
    _exit(0);
}
#else
static void krun_reaper_send(int32_t op, int32_t pgid) { (void)op; (void)pgid; }
#endif

static void krun_broker_stop_handler(int sig) {
    (void)sig;
    int saved = errno;
    g_broker_stop = 1;
    if (g_broker_wake[1] >= 0) {
        uint8_t b = 1;
        ssize_t _w = write(g_broker_wake[1], &b, 1); (void)_w;
    }
    errno = saved;
}

static void krun_reset_child_lifecycle(pid_t parent_pid) {
    if (g_broker_wake[0] >= 0) { close(g_broker_wake[0]); g_broker_wake[0] = -1; }
    if (g_broker_wake[1] >= 0) { close(g_broker_wake[1]); g_broker_wake[1] = -1; }
#if defined(__APPLE__)
    if (g_reaper_wfd >= 0) { close(g_reaper_wfd); g_reaper_wfd = -1; }
    g_reaper_pid = -1;
#endif
    int was_broker = g_broker_lifecycle;
    g_broker_lifecycle = 0;
    g_broker_stop = 0;
    if (was_broker) {
        struct sigaction dfl = {0};
        dfl.sa_handler = SIG_DFL;
        sigemptyset(&dfl.sa_mask);
        sigaction(SIGTERM, &dfl, NULL);
        sigaction(SIGINT, &dfl, NULL);
        sigaction(SIGHUP, &dfl, NULL);
        sigaction(SIGPIPE, &dfl, NULL);
#if defined(__linux__)
        if (parent_pid > 1) {
            prctl(PR_SET_PDEATHSIG, SIGKILL);
            if (getppid() != parent_pid) _exit(128 + SIGKILL);
        }
#endif
    }
    (void)parent_pid;
}

int32_t krun_broker_lifecycle_init(void) {
    g_broker_stop = 0;
    if (g_broker_wake[0] >= 0) { close(g_broker_wake[0]); g_broker_wake[0] = -1; }
    if (g_broker_wake[1] >= 0) { close(g_broker_wake[1]); g_broker_wake[1] = -1; }
    if (pipe(g_broker_wake) != 0) return -1;
    krun_set_nb_cloexec(g_broker_wake[0]);
    krun_set_nb_cloexec(g_broker_wake[1]);
    struct sigaction sa = {0};
    sa.sa_handler = krun_broker_stop_handler;
    sigemptyset(&sa.sa_mask);
    sigaction(SIGTERM, &sa, NULL);
    sigaction(SIGINT, &sa, NULL);
    sigaction(SIGHUP, &sa, NULL);
    signal(SIGPIPE, SIG_IGN);
    g_broker_lifecycle = 1;
#if defined(__APPLE__)
    if (g_reaper_wfd < 0) {
        int rp[2] = {-1, -1};
        if (pipe(rp) == 0) {
            fcntl(rp[0], F_SETFD, FD_CLOEXEC);
            fcntl(rp[1], F_SETFD, FD_CLOEXEC);
            pid_t rpid = fork();
            if (rpid == 0) {
                close(rp[1]);
                if (g_broker_wake[0] >= 0) close(g_broker_wake[0]);
                if (g_broker_wake[1] >= 0) close(g_broker_wake[1]);
                setpgid(0, 0);
                signal(SIGTERM, SIG_IGN);
                signal(SIGINT, SIG_IGN);
                signal(SIGHUP, SIG_IGN);
                signal(SIGPIPE, SIG_IGN);
                int dn = open("/dev/null", O_RDWR);
                if (dn >= 0) {
                    dup2(dn, 0); dup2(dn, 1); dup2(dn, 2);
                    if (dn > 2) close(dn);
                }
                krun_reaper_loop(rp[0]);
            } else if (rpid > 0) {
                close(rp[0]);
                g_reaper_wfd = rp[1];
                g_reaper_pid = rpid;
            } else {
                close(rp[0]); close(rp[1]);
            }
        }
    }
#endif
    return 0;
}

int32_t krun_broker_stopping(void) { return g_broker_stop != 0; }

void krun_broker_lifecycle_close(void) {
#if defined(__APPLE__)
    if (g_reaper_wfd >= 0) {
        close(g_reaper_wfd);
        g_reaper_wfd = -1;
    }
    if (g_reaper_pid > 0) {
        int wst = 0;
        while (waitpid(g_reaper_pid, &wst, 0) < 0 && errno == EINTR) {}
        g_reaper_pid = -1;
    }
#endif
    if (g_broker_wake[0] >= 0) { close(g_broker_wake[0]); g_broker_wake[0] = -1; }
    if (g_broker_wake[1] >= 0) { close(g_broker_wake[1]); g_broker_wake[1] = -1; }
    g_broker_lifecycle = 0;
}

static char **krun_split_nul(const uint8_t *buf, int64_t len, int *cnt_out) {
    int cnt = 0;
    for (int64_t i = 0; i < len; ) {
        int64_t e = i;
        while (e < len && buf[e] != 0) e++;
        if (e > i) cnt++;
        i = e + 1;
    }
    char **vec = (char **)calloc((size_t)cnt + 1, sizeof(char *));
    if (!vec) return NULL;
    int idx = 0;
    for (int64_t i = 0; i < len && idx < cnt; ) {
        int64_t e = i;
        while (e < len && buf[e] != 0) e++;
        if (e > i) {
            size_t sl = (size_t)(e - i);
            char *s = (char *)malloc(sl + 1);
            if (s) { memcpy(s, buf + i, sl); s[sl] = 0; vec[idx++] = s; }
        }
        i = e + 1;
    }
    vec[idx] = NULL;
    if (cnt_out) *cnt_out = idx;
    return vec;
}

static void krun_free_vec(char **vec) {
    if (!vec) return;
    for (int i = 0; vec[i]; i++) free(vec[i]);
    free(vec);
}

typedef struct {
    int used;
    int is_pty;
    int isolated_job;
    pid_t pid;
    int master_fd;
    int out_fd;
    int err_fd;
    int done;
    int exit_code;
    int64_t cpu_ms;
    int64_t peak_rss;
    int64_t pids_peak;
    int was_sigkill;
} KrunProcSlot;

#define KRUN_MAX_SLOTS 64
static KrunProcSlot g_slots[KRUN_MAX_SLOTS];

static int krun_alloc_slot(void) {
    for (int i = 0; i < KRUN_MAX_SLOTS; i++) {
        if (!g_slots[i].used) {
            memset(&g_slots[i], 0, sizeof(g_slots[i]));
            g_slots[i].used = 1;
            g_slots[i].master_fd = -1;
            g_slots[i].out_fd = -1;
            g_slots[i].err_fd = -1;
            return i + 1;
        }
    }
    return -1;
}

#if defined(__APPLE__)
#include <limits.h>
static void krun_sb_append(char *dst, size_t cap, size_t *len, const char *s) {
    while (*s && *len + 1 < cap) dst[(*len)++] = *s++;
    dst[*len] = 0;
}

static void krun_sb_append_rw_subpath(char *dst, size_t cap, size_t *len, const char *p) {
    if (!p || !p[0]) return;
    char resolved[PATH_MAX];
    const char *use = realpath(p, resolved) ? resolved : p;
    krun_sb_append(dst, cap, len, "(allow file-write* (subpath \"");
    for (const char *c = use; *c && *len + 3 < cap; c++) {
        if (*c == '"' || *c == 92) dst[(*len)++] = 92;
        dst[(*len)++] = *c;
    }
    dst[*len] = 0;
    krun_sb_append(dst, cap, len, "\"))");
}
#endif

/* After fork, avoid stdio and do not expose host paths or sandbox rules. */
static void krun_spawn_failure(int fd, const char *stage, int status) {
    char code[16];
    size_t i = sizeof(code);
    code[--i] = '\n';
    unsigned n = (unsigned)status;
    if (status < 0) n = 0u - n;
    do { code[--i] = '0' + n % 10; n /= 10; } while (n);
    if (status < 0) code[--i] = '-';
    (void)write(fd, stage, strlen(stage));
    (void)write(fd, code+i, sizeof(code)-i);
    _exit(126);
}

static void krun_apply_unix_sandbox(int64_t mem_max, int64_t pids_max, int64_t fsize_max,
                                    int32_t net_mode, int32_t block_private,
                                    const char *cwd_c, const uint8_t *rw_nul, int64_t rw_len) {
    /* Cap RLIMIT_NOFILE <= 4096 (soft & hard) */
    struct rlimit rl;
    if (getrlimit(RLIMIT_NOFILE, &rl) == 0) {
        if (rl.rlim_max == RLIM_INFINITY || rl.rlim_max > 4096) rl.rlim_max = 4096;
        if (rl.rlim_cur > rl.rlim_max) rl.rlim_cur = rl.rlim_max;
        setrlimit(RLIMIT_NOFILE, &rl);
    }
    if (fsize_max > 0) {
        struct rlimit rf = { (rlim_t)fsize_max, (rlim_t)fsize_max };
        setrlimit(RLIMIT_FSIZE, &rf);
    }
#if defined(__APPLE__)
    (void)mem_max; (void)pids_max;
    if (net_mode >= 0) {
        char prof[16384];
        size_t plen = 0;
        prof[0] = 0;
        krun_sb_append(prof, sizeof(prof), &plen,
            "(version 1)(allow default)"
            "(deny file-read* (regex #\"^/Users/[^/]+/(\\.ssh|\\.aws|\\.gnupg|\\.kube|\\.config/gcloud)\"))"
            "(deny file-write*)"
            "(allow file-write* (subpath \"/dev\") (subpath \"/tmp\") (subpath \"/private/tmp\") (subpath \"/var/folders\") (subpath \"/private/var/folders\"))");
        if (cwd_c && cwd_c[0]) krun_sb_append_rw_subpath(prof, sizeof(prof), &plen, cwd_c);
        if (rw_nul && rw_len > 0) {
            for (int64_t off = 0; off < rw_len; ) {
                int64_t end = off;
                while (end < rw_len && rw_nul[end] != 0) end++;
                if (end > off && (end - off) < PATH_MAX) {
                    char tmp[PATH_MAX];
                    memcpy(tmp, rw_nul + off, (size_t)(end - off));
                    tmp[end - off] = 0;
                    krun_sb_append_rw_subpath(prof, sizeof(prof), &plen, tmp);
                }
                off = end + 1;
            }
        }
        if (net_mode == 0) {
            krun_sb_append(prof, sizeof(prof), &plen, "(deny network*)");
        } else if (net_mode == 1) {
            krun_sb_append(prof, sizeof(prof), &plen,
                "(deny network-outbound (remote ip \"*:*\"))(allow network-outbound (remote ip \"localhost:*\"))");
        } else if (net_mode == 2 && block_private) {
            krun_sb_append(prof, sizeof(prof), &plen,
                "(deny network-outbound (remote ip \"*:853\"))");
        }
        char *sberr = NULL;
        int sbrc = sandbox_init(prof, 0, &sberr);
        if (sberr) sandbox_free_error(sberr);
        if (sbrc != 0) krun_spawn_failure(2, "krun: sandbox_init status ", sbrc);
    }
#elif defined(__linux__)
    (void)cwd_c; (void)rw_nul; (void)rw_len; (void)block_private;
    if (mem_max > 0) {
        rlim_t vlim = (rlim_t)mem_max * 4;
        if (vlim < (rlim_t)mem_max) vlim = (rlim_t)mem_max;
        struct rlimit rm = { vlim, vlim };
        setrlimit(RLIMIT_AS, &rm);
    }
    if (pids_max > 0) {
        struct rlimit rp = { (rlim_t)pids_max, (rlim_t)pids_max };
        setrlimit(RLIMIT_NPROC, &rp);
    }
    if (net_mode >= 0) {
        if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0) _exit(126);
        /* Real kernel seccomp-bpf: block BPF, PTRACE, IO_URING, UNSHARE, MOUNT, CLONE3->ENOSYS, x32, + offline socket */
#if defined(__x86_64__)
        uint32_t nr_bpf = 321, nr_ptrace = 101, nr_iouring = 425, nr_unshare = 272, nr_mount = 165, nr_clone3 = 435;
        uint32_t nr_connect = 42, nr_sendto = 44, nr_sendmsg = 46, nr_sendmmsg = 307;
#else
        uint32_t nr_bpf = 280, nr_ptrace = 117, nr_iouring = 425, nr_unshare = 97, nr_mount = 40, nr_clone3 = 435;
        uint32_t nr_connect = 203, nr_sendto = 206, nr_sendmsg = 211, nr_sendmmsg = 269;
#endif
        struct sock_filter f[32];
        int k = 0;
        f[k++] = (struct sock_filter)BPF_STMT(BPF_LD | BPF_W | BPF_ABS, (uint32_t)offsetof(struct seccomp_data, nr));
        f[k++] = (struct sock_filter)BPF_JUMP(BPF_JMP | BPF_JGE | BPF_K, 0x40000000u, 0, 1);
        f[k++] = (struct sock_filter)BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | EPERM);
        f[k++] = (struct sock_filter)BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, nr_clone3, 0, 1);
        f[k++] = (struct sock_filter)BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | ENOSYS);
        f[k++] = (struct sock_filter)BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, nr_bpf, 4, 0);
        f[k++] = (struct sock_filter)BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, nr_ptrace, 3, 0);
        f[k++] = (struct sock_filter)BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, nr_iouring, 2, 0);
        f[k++] = (struct sock_filter)BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, nr_unshare, 1, 0);
        f[k++] = (struct sock_filter)BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, nr_mount, 0, 1);
        f[k++] = (struct sock_filter)BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | EPERM);
        if (net_mode == 0) {
            f[k++] = (struct sock_filter)BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, nr_connect, 3, 0);
            f[k++] = (struct sock_filter)BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, nr_sendto, 2, 0);
            f[k++] = (struct sock_filter)BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, nr_sendmsg, 1, 0);
            f[k++] = (struct sock_filter)BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, nr_sendmmsg, 0, 1);
            f[k++] = (struct sock_filter)BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | EPERM);
        }
        f[k++] = (struct sock_filter)BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW);
        struct sock_fprog prog = { (unsigned short)k, f };
        if (prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER, &prog) != 0) _exit(126); /* fail-closed */
    }
#else
    (void)mem_max; (void)pids_max; (void)net_mode; (void)block_private; (void)cwd_c; (void)rw_nul; (void)rw_len;
#endif
}

/* Spawn isolated job with arbitrary-size binary stdin (unlinked temp file, zero pipe deadlock),
   dedicated process group (setpgid), OS RLIMITs, macOS Seatbelt net+fs sandbox, and Linux seccomp-bpf. */
int64_t krun_job_spawn(const uint8_t *argv_nul, int64_t argv_len,
                       const uint8_t *cwd, int64_t cwd_len,
                       const uint8_t *env_nul, int64_t env_len,
                       const uint8_t *stdin_buf, int64_t stdin_len,
                       int64_t mem_max, int64_t pids_max, int64_t fsize_max,
                       int32_t net_mode, int32_t block_private,
                       const uint8_t *rw_nul, int64_t rw_len) {
    int argc = 0;
    char **argv = krun_split_nul(argv_nul, argv_len, &argc);
    if (!argv || argc == 0) { krun_free_vec(argv); return -1; }
    char **envp = (env_len > 0) ? krun_split_nul(env_nul, env_len, NULL) : NULL;

    int slot_id = krun_alloc_slot();
    if (slot_id < 0) { krun_free_vec(argv); krun_free_vec(envp); return -1; }

    int out_p[2] = {-1, -1}, err_p[2] = {-1, -1};
    if (pipe(out_p) != 0 || pipe(err_p) != 0) {
        if (out_p[0] >= 0) { close(out_p[0]); close(out_p[1]); }
        if (err_p[0] >= 0) { close(err_p[0]); close(err_p[1]); }
        g_slots[slot_id - 1].used = 0;
        krun_free_vec(argv); krun_free_vec(envp);
        return -1;
    }

    int in_fd = -1;
    if (stdin_len > 0 && stdin_buf) {
        if (stdin_len <= 65536) {
            int in_p[2] = {-1, -1};
            if (pipe(in_p) == 0) {
                int fl = fcntl(in_p[1], F_GETFL);
                if (fl >= 0) fcntl(in_p[1], F_SETFL, fl | O_NONBLOCK);
                int64_t off = 0;
                while (off < stdin_len) {
                    ssize_t w = write(in_p[1], stdin_buf + off, (size_t)(stdin_len - off));
                    if (w > 0) { off += w; continue; }
                    if (w < 0 && errno == EINTR) continue;
                    break;
                }
                close(in_p[1]);
                if (off == stdin_len) {
                    in_fd = in_p[0];
                } else {
                    close(in_p[0]);
                }
            }
        }
        if (in_fd < 0) {
            char tmpl[] = "/tmp/krun-in-XXXXXX";
            in_fd = mkstemp(tmpl);
            if (in_fd >= 0) {
                unlink(tmpl);
                int64_t off = 0;
                while (off < stdin_len) {
                    ssize_t w = write(in_fd, stdin_buf + off, (size_t)(stdin_len - off));
                    if (w <= 0) break;
                    off += w;
                }
                lseek(in_fd, 0, SEEK_SET);
            }
        }
    } else {
        in_fd = open("/dev/null", O_RDONLY);
    }

    char cwd_c[4096];
    int has_cwd = 0;
    if (cwd_len > 0 && cwd_len < (int64_t)sizeof(cwd_c)) {
        memcpy(cwd_c, cwd, (size_t)cwd_len);
        cwd_c[cwd_len] = 0;
        has_cwd = 1;
    }

    pid_t parent_pid = getpid();
    pid_t pid = fork();
    if (pid < 0) {
        close(out_p[0]); close(out_p[1]);
        close(err_p[0]); close(err_p[1]);
        if (in_fd >= 0) close(in_fd);
        g_slots[slot_id - 1].used = 0;
        krun_free_vec(argv); krun_free_vec(envp);
        return -1;
    }
    if (pid == 0) {
#if defined(__APPLE__)
        /* The parent also assigns this group. Darwin can return EPERM on
           a concurrent duplicate request even when we are already leader. */
        if (setpgid(0, 0) < 0 && getpgrp() != getpid())
            krun_spawn_failure(err_p[1], "krun: setpgid errno ", errno);
#else
        setpgid(0, 0);
#endif
        krun_reset_child_lifecycle(parent_pid);
        if (g_supervisor) {
            struct sigaction term = {0};
            term.sa_handler = SIG_DFL;
            sigemptyset(&term.sa_mask);
            sigset_t mask;
            sigemptyset(&mask);
            sigaddset(&mask, SIGTERM);
            if (sigaction(SIGTERM, &term, NULL) != 0 ||
                sigprocmask(SIG_UNBLOCK, &mask, NULL) != 0)
                krun_spawn_failure(err_p[1], "krun: SIGTERM setup errno ", errno);
        }
        if (in_fd >= 0) { dup2(in_fd, 0); close(in_fd); }
        dup2(out_p[1], 1);
        dup2(err_p[1], 2);
        close(out_p[0]); close(out_p[1]);
        close(err_p[0]); close(err_p[1]);
        if (has_cwd && chdir(cwd_c) != 0) krun_spawn_failure(2, "krun: chdir errno ", errno);
        krun_apply_unix_sandbox(mem_max, pids_max, fsize_max, net_mode, block_private, has_cwd ? cwd_c : NULL, rw_nul, rw_len);
        if (envp) {
            extern char **environ;
            environ = envp;
        }
        execvp(argv[0], argv);
        _exit(127);
    }

    int isolated = setpgid(pid, pid) == 0 || getpgid(pid) == pid;
    if (isolated) krun_reaper_send(1, (int32_t)pid);
    close(out_p[1]);
    close(err_p[1]);
    if (in_fd >= 0) close(in_fd);
    krun_set_nb_cloexec(out_p[0]);
    krun_set_nb_cloexec(err_p[0]);
    krun_free_vec(argv);
    krun_free_vec(envp);

    KrunProcSlot *s = &g_slots[slot_id - 1];
    s->is_pty = 0;
    s->isolated_job = isolated;
    s->pid = pid;
    s->out_fd = out_p[0];
    s->err_fd = err_p[0];
    return (int64_t)slot_id;
}

/* Spawn real interactive PTY session (or pipe session when use_pty==0) with fail-closed OS sandbox. */
int64_t krun_pty_spawn(const uint8_t *argv_nul, int64_t argv_len,
                       const uint8_t *cwd, int64_t cwd_len,
                       const uint8_t *env_nul, int64_t env_len,
                       int32_t use_pty, int32_t cols, int32_t rows,
                       int32_t net_mode, int32_t block_private,
                       const uint8_t *rw_nul, int64_t rw_len) {
    int argc = 0;
    char **argv = krun_split_nul(argv_nul, argv_len, &argc);
    if (!argv || argc == 0) { krun_free_vec(argv); return -1; }
    char **envp = (env_len > 0) ? krun_split_nul(env_nul, env_len, NULL) : NULL;
    int slot_id = krun_alloc_slot();
    if (slot_id < 0) { krun_free_vec(argv); krun_free_vec(envp); return -1; }

    char cwd_c[4096];
    int has_cwd = 0;
    if (cwd_len > 0 && cwd_len < (int64_t)sizeof(cwd_c)) {
        memcpy(cwd_c, cwd, (size_t)cwd_len);
        cwd_c[cwd_len] = 0;
        has_cwd = 1;
    }

    if (use_pty) {
        int mfd = posix_openpt(O_RDWR | O_NOCTTY);
        if (mfd < 0 || grantpt(mfd) != 0 || unlockpt(mfd) != 0) {
            if (mfd >= 0) close(mfd);
            g_slots[slot_id - 1].used = 0;
            krun_free_vec(argv); krun_free_vec(envp);
            return -1;
        }
        char *sname = ptsname(mfd);
        if (!sname) {
            close(mfd);
            g_slots[slot_id - 1].used = 0;
            krun_free_vec(argv); krun_free_vec(envp);
            return -1;
        }
        char sname_copy[256];
        strncpy(sname_copy, sname, sizeof(sname_copy) - 1);
        sname_copy[sizeof(sname_copy) - 1] = 0;

        struct winsize ws;
        memset(&ws, 0, sizeof(ws));
        ws.ws_col = (unsigned short)(cols > 0 ? cols : 80);
        ws.ws_row = (unsigned short)(rows > 0 ? rows : 24);
        ioctl(mfd, TIOCSWINSZ, &ws);

        pid_t parent_pid = getpid();
        pid_t pid = fork();
        if (pid < 0) {
            close(mfd);
            g_slots[slot_id - 1].used = 0;
            krun_free_vec(argv); krun_free_vec(envp);
            return -1;
        }
        if (pid == 0) {
            close(mfd);
            setsid();
            krun_reset_child_lifecycle(parent_pid);
            int sfd = open(sname_copy, O_RDWR);
            if (sfd < 0) _exit(126);
#ifdef TIOCSCTTY
            ioctl(sfd, TIOCSCTTY, 0);
#endif
            ioctl(sfd, TIOCSWINSZ, &ws);
            dup2(sfd, 0);
            dup2(sfd, 1);
            dup2(sfd, 2);
            if (sfd > 2) close(sfd);
            if (has_cwd) { if (chdir(cwd_c) != 0) _exit(126); }
            krun_apply_unix_sandbox(0, 0, 0, net_mode, block_private, has_cwd ? cwd_c : NULL, rw_nul, rw_len);
            if (envp) {
                extern char **environ;
                environ = envp;
            }
            execvp(argv[0], argv);
            _exit(127);
        }
        krun_reaper_send(1, (int32_t)pid);
        krun_set_nb_cloexec(mfd);
        krun_free_vec(argv);
        krun_free_vec(envp);
        KrunProcSlot *s = &g_slots[slot_id - 1];
        s->is_pty = 1;
        s->pid = pid;
        s->master_fd = mfd;
        return (int64_t)slot_id;
    }

    /* Non-PTY interactive pipe session */
    int in_p[2] = {-1, -1}, out_p[2] = {-1, -1}, err_p[2] = {-1, -1};
    if (pipe(in_p) != 0 || pipe(out_p) != 0 || pipe(err_p) != 0) {
        if (in_p[0] >= 0) { close(in_p[0]); close(in_p[1]); }
        if (out_p[0] >= 0) { close(out_p[0]); close(out_p[1]); }
        if (err_p[0] >= 0) { close(err_p[0]); close(err_p[1]); }
        g_slots[slot_id - 1].used = 0;
        krun_free_vec(argv); krun_free_vec(envp);
        return -1;
    }
    pid_t parent_pid = getpid();
    pid_t pid = fork();
    if (pid < 0) {
        close(in_p[0]); close(in_p[1]); close(out_p[0]); close(out_p[1]); close(err_p[0]); close(err_p[1]);
        g_slots[slot_id - 1].used = 0;
        krun_free_vec(argv); krun_free_vec(envp);
        return -1;
    }
    if (pid == 0) {
        setpgid(0, 0);
        krun_reset_child_lifecycle(parent_pid);
        dup2(in_p[0], 0); dup2(out_p[1], 1); dup2(err_p[1], 2);
        close(in_p[0]); close(in_p[1]); close(out_p[0]); close(out_p[1]); close(err_p[0]); close(err_p[1]);
        if (has_cwd) { if (chdir(cwd_c) != 0) _exit(126); }
        krun_apply_unix_sandbox(0, 0, 0, net_mode, block_private, has_cwd ? cwd_c : NULL, rw_nul, rw_len);
        if (envp) { extern char **environ; environ = envp; }
        execvp(argv[0], argv);
        _exit(127);
    }
    setpgid(pid, pid);
    krun_reaper_send(1, (int32_t)pid);
    close(in_p[0]); close(out_p[1]); close(err_p[1]);
    krun_set_nb_cloexec(in_p[1]);
    krun_set_nb_cloexec(out_p[0]);
    krun_set_nb_cloexec(err_p[0]);
    krun_free_vec(argv);
    krun_free_vec(envp);
    KrunProcSlot *s = &g_slots[slot_id - 1];
    s->is_pty = 0;
    s->pid = pid;
    s->master_fd = in_p[1];
    s->out_fd = out_p[0];
    s->err_fd = err_p[0];
    return (int64_t)slot_id;
}

int32_t krun_pty_resize(int64_t id, int32_t cols, int32_t rows) {
    if (id <= 0 || id > KRUN_MAX_SLOTS) return -1;
    KrunProcSlot *s = &g_slots[id - 1];
    if (!s->used || !s->is_pty || s->master_fd < 0) return -1;
    struct winsize ws;
    memset(&ws, 0, sizeof(ws));
    ws.ws_col = (unsigned short)(cols > 0 ? cols : 80);
    ws.ws_row = (unsigned short)(rows > 0 ? rows : 24);
    int r = ioctl(s->master_fd, TIOCSWINSZ, &ws);
    if (s->pid > 0) kill(-s->pid, SIGWINCH);
    return r;
}

int64_t krun_pty_write(int64_t id, const uint8_t *buf, int64_t len) {
    if (id <= 0 || id > KRUN_MAX_SLOTS || len <= 0) return 0;
    KrunProcSlot *s = &g_slots[id - 1];
    if (!s->used || s->master_fd < 0) return -1;
    int64_t off = 0;
    int eagain_tries = 0;
    while (off < len) {
        ssize_t n = write(s->master_fd, buf + off, (size_t)(len - off));
        if (n < 0) {
            if (errno == EINTR) continue;
            if (errno == EAGAIN || errno == EWOULDBLOCK) {
                if (++eagain_tries > 500) return (off > 0) ? off : -1;
                usleep(1000);
                continue;
            }
            return -1;
        }
        if (n == 0) break;
        eagain_tries = 0;
        off += n;
    }
    return off;
}

int64_t krun_proc_read_out(int64_t id, uint8_t *buf, int64_t cap) {
    if (id <= 0 || id > KRUN_MAX_SLOTS || cap <= 0) return 0;
    KrunProcSlot *s = &g_slots[id - 1];
    if (!s->used) return 0;
    int fd = s->is_pty ? s->master_fd : s->out_fd;
    if (fd < 0) return 0;
    ssize_t n = read(fd, buf, (size_t)cap);
    if (n > 0) return (int64_t)n;
    if (n == 0 && !s->is_pty) { close(s->out_fd); s->out_fd = -1; }
    return 0;
}

int64_t krun_proc_read_err(int64_t id, uint8_t *buf, int64_t cap) {
    if (id <= 0 || id > KRUN_MAX_SLOTS || cap <= 0) return 0;
    KrunProcSlot *s = &g_slots[id - 1];
    if (!s->used || s->is_pty || s->err_fd < 0) return 0;
    ssize_t n = read(s->err_fd, buf, (size_t)cap);
    if (n > 0) return (int64_t)n;
    if (n == 0) { close(s->err_fd); s->err_fd = -1; }
    return 0;
}

static int g_worker_watch_fds[8] = {-1, -1, -1, -1, -1, -1, -1, -1};
void krun_broker_watch_fd(int32_t slot, int32_t fd) {
    if (slot >= 0 && slot < 8) g_worker_watch_fds[slot] = fd;
}

int32_t krun_broker_poll(int32_t stdin_fd, int32_t timeout_ms) {
    if (g_broker_stop) return -1;
    struct pollfd pfds[2 + KRUN_MAX_SLOTS * 2 + 8];
    nfds_t nfds = 0;
    pfds[nfds].fd = stdin_fd;
    pfds[nfds].events = POLLIN;
    pfds[nfds].revents = 0;
    nfds++;
    int wake_idx = -1;
    if (g_broker_wake[0] >= 0) {
        wake_idx = (int)nfds;
        pfds[nfds].fd = g_broker_wake[0];
        pfds[nfds].events = POLLIN;
        pfds[nfds].revents = 0;
        nfds++;
    }
    for (int i = 0; i < KRUN_MAX_SLOTS; i++) {
        if (!g_slots[i].used || g_slots[i].done) continue;
        int fd1 = g_slots[i].is_pty ? g_slots[i].master_fd : g_slots[i].out_fd;
        if (fd1 >= 0) {
            pfds[nfds].fd = fd1;
            pfds[nfds].events = POLLIN;
            pfds[nfds].revents = 0;
            nfds++;
        }
        if (!g_slots[i].is_pty && g_slots[i].err_fd >= 0) {
            pfds[nfds].fd = g_slots[i].err_fd;
            pfds[nfds].events = POLLIN;
            pfds[nfds].revents = 0;
            nfds++;
        }
    }
    for (int i = 0; i < 8; i++) {
        if (g_worker_watch_fds[i] >= 0) {
            pfds[nfds].fd = g_worker_watch_fds[i];
            pfds[nfds].events = POLLIN;
            pfds[nfds].revents = 0;
            nfds++;
        }
    }
    int r = poll(pfds, nfds, timeout_ms);
    if (g_broker_stop) return -1;
    if (wake_idx >= 0 && r > 0 && pfds[wake_idx].revents != 0) return -1;
    if (r < 0) return (errno == EINTR) ? 0 : -1;
    if (r == 0) return 0;
    if (pfds[0].revents != 0) return 1;
    return 2;
}

int32_t krun_proc_signal(int64_t id, int32_t sig) {
    if (id <= 0 || id > KRUN_MAX_SLOTS) return -1;
    KrunProcSlot *s = &g_slots[id - 1];
    if (!s->used || s->pid <= 0) return -1;
    if (sig == 2 && s->is_pty && s->master_fd >= 0) {
        uint8_t ctrlc = 3;
        return write(s->master_fd, &ctrlc, 1) == 1 ? 0 : -1;
    }
    int r = kill(-s->pid, sig);
    if (r != 0) r = kill(s->pid, sig);
    return r;
}

// Only the owning supervisor can confirm a still-waitable child. Do not reap it.
int32_t krun_job_live(int64_t id) {
    if (id <= 0 || id > KRUN_MAX_SLOTS) return 0;
    KrunProcSlot *s = &g_slots[id - 1];
    if (!s->used || s->done || s->pid <= 0) return 0;
    siginfo_t info = {0};
    return waitid(P_PID, s->pid, &info, WEXITED | WNOHANG | WNOWAIT) == 0 && info.si_pid == 0;
}

int32_t krun_proc_poll_exit(int64_t id, int32_t *code_out) {
    if (id <= 0 || id > KRUN_MAX_SLOTS) return 1;
    KrunProcSlot *s = &g_slots[id - 1];
    if (!s->used) return 1;
    if (s->done) {
        if (code_out) *code_out = s->exit_code;
        return 1;
    }
    int st = 0;
    struct rusage ru;
    memset(&ru, 0, sizeof(ru));
#if defined(__APPLE__)
    // Darwin knix forks native children for guest processes. End an isolated
    // job's group while its exited leader still pins the group ID. Sessions
    // use their own lifecycle, including sessions running without a PTY.
    if (s->isolated_job && s->pid > 1) {
        siginfo_t info = {0};
        if (waitid(P_PID, s->pid, &info, WEXITED | WNOHANG | WNOWAIT) != 0 ||
            info.si_pid != s->pid) return 0;
        kill(-s->pid, SIGKILL);
        krun_reaper_send(2, (int32_t)s->pid);
    }
#endif
    pid_t r = wait4(s->pid, &st, WNOHANG, &ru);
    if (r == s->pid) {
        krun_reaper_send(2, (int32_t)s->pid);
        s->done = 1;
        s->cpu_ms = (int64_t)(ru.ru_utime.tv_sec + ru.ru_stime.tv_sec) * 1000
                  + (int64_t)(ru.ru_utime.tv_usec + ru.ru_stime.tv_usec) / 1000;
#if defined(__APPLE__)
        s->peak_rss = (int64_t)ru.ru_maxrss;
#else
        s->peak_rss = (int64_t)ru.ru_maxrss * 1024;
#endif
        s->pids_peak = 1;
        if (WIFEXITED(st)) s->exit_code = WEXITSTATUS(st);
        else if (WIFSIGNALED(st)) {
            s->exit_code = 128 + WTERMSIG(st);
            if (WTERMSIG(st) == SIGKILL) s->was_sigkill = 1;
        }
        else s->exit_code = 1;
        if (code_out) *code_out = s->exit_code;
        return 1;
    }
    return 0;
}

int32_t krun_proc_metrics(int64_t id, int64_t *cpu_ms_out, int64_t *peak_rss_out,
                          int64_t *pids_peak_out, int32_t *sigkill_out) {
    if (id <= 0 || id > KRUN_MAX_SLOTS) return -1;
    KrunProcSlot *s = &g_slots[id - 1];
    if (!s->used) return -1;
    if (cpu_ms_out) *cpu_ms_out = s->cpu_ms;
    if (peak_rss_out) *peak_rss_out = s->peak_rss;
    if (pids_peak_out) *pids_peak_out = s->pids_peak > 0 ? s->pids_peak : 1;
    if (sigkill_out) *sigkill_out = s->was_sigkill;
    return 0;
}

int32_t krun_spawn_detached(const uint8_t *argv_nul, int64_t argv_len) {
    (void)argv_nul; (void)argv_len;
    return -1;
}

int64_t krun_proc_rss_bytes(int64_t id) {
    if (id <= 0 || id > KRUN_MAX_SLOTS) return 0;
    KrunProcSlot *s = &g_slots[id - 1];
    if (!s->used || s->pid <= 0 || s->done) return 0;
#if defined(__APPLE__)
    int nbytes = proc_listpids(PROC_PGRP_ONLY, (uint32_t)s->pid, NULL, 0);
    int64_t total = 0;
    int seen_leader = 0;
    if (nbytes > 0) {
        int cap = nbytes / (int)sizeof(pid_t) + 8;
        if (cap > 256) cap = 256;
        pid_t pids[256];
        int got = proc_listpids(PROC_PGRP_ONLY, (uint32_t)s->pid, pids, cap * (int)sizeof(pid_t));
        int cnt = got > 0 ? got / (int)sizeof(pid_t) : 0;
        for (int i = 0; i < cnt; i++) {
            if (pids[i] <= 0) continue;
            if (pids[i] == s->pid) seen_leader = 1;
            struct proc_taskinfo pti;
            if (proc_pidinfo(pids[i], PROC_PIDTASKINFO, 0, &pti, sizeof(pti)) == (int)sizeof(pti)) {
                int64_t r = (int64_t)pti.pti_resident_size;
                if (r > 0) {
                    if (total > INT64_MAX - r) total = INT64_MAX;
                    else total += r;
                }
            }
        }
    }
    if (!seen_leader) {
        struct proc_taskinfo pti;
        if (proc_pidinfo(s->pid, PROC_PIDTASKINFO, 0, &pti, sizeof(pti)) == (int)sizeof(pti)) {
            int64_t r = (int64_t)pti.pti_resident_size;
            if (r > 0) {
                if (total > INT64_MAX - r) total = INT64_MAX;
                else total += r;
            }
        }
    }
    return total;
#elif defined(__linux__)
    int64_t ps = (int64_t)sysconf(_SC_PAGESIZE);
    int64_t total_pages = 0;
    char path[96];
    snprintf(path, sizeof(path), "/proc/%d/statm", (int)s->pid);
    FILE *f = fopen(path, "r");
    if (f) {
        long sz = 0, res = 0;
        if (fscanf(f, "%ld %ld", &sz, &res) == 2 && res > 0) total_pages += res;
        fclose(f);
    }
    snprintf(path, sizeof(path), "/proc/%d/task/%d/children", (int)s->pid, (int)s->pid);
    FILE *cf = fopen(path, "r");
    if (cf) {
        int cpid = 0;
        while (fscanf(cf, "%d", &cpid) == 1) {
            if (cpid <= 0) continue;
            snprintf(path, sizeof(path), "/proc/%d/statm", cpid);
            FILE *f2 = fopen(path, "r");
            if (f2) {
                long sz2 = 0, res2 = 0;
                if (fscanf(f2, "%ld %ld", &sz2, &res2) == 2 && res2 > 0) total_pages += res2;
                fclose(f2);
            }
        }
        fclose(cf);
    }
    return total_pages * ps;
#else
    return 0;
#endif
}

void krun_proc_close(int64_t id) {
    if (id <= 0 || id > KRUN_MAX_SLOTS) return;
    KrunProcSlot *s = &g_slots[id - 1];
    if (!s->used) return;
    if (!s->done && s->pid > 0) {
        kill(-s->pid, SIGKILL);
        kill(s->pid, SIGKILL);
        krun_reaper_send(2, (int32_t)s->pid);
        int st = 0;
        while (waitpid(s->pid, &st, 0) < 0 && errno == EINTR) {}
    }
    if (s->master_fd >= 0) close(s->master_fd);
    if (s->out_fd >= 0) close(s->out_fd);
    if (s->err_fd >= 0) close(s->err_fd);
    memset(s, 0, sizeof(*s));
}

int64_t krun_self_open_fds(void) {
#if defined(__APPLE__)
    const char *dirp = "/dev/fd";
#else
    const char *dirp = "/proc/self/fd";
#endif
    DIR *d = opendir(dirp);
    if (!d) return 12;
    int64_t cnt = 0;
    struct dirent *de;
    while ((de = readdir(d)) != NULL) {
        if (de->d_name[0] != '.') cnt++;
    }
    closedir(d);
    return cnt > 0 ? cnt - 1 : 0;
}

int64_t krun_self_rss_bytes(void) {
#if defined(__APPLE__)
    struct mach_task_basic_info info;
    mach_msg_type_number_t cnt = MACH_TASK_BASIC_INFO_COUNT;
    if (task_info(mach_task_self(), MACH_TASK_BASIC_INFO, (task_info_t)&info, &cnt) == KERN_SUCCESS) {
        return (int64_t)info.resident_size;
    }
    return 4 * 1024 * 1024;
#elif defined(__linux__)
    FILE *f = fopen("/proc/self/statm", "r");
    if (!f) return 4 * 1024 * 1024;
    long sz = 0, res = 0;
    if (fscanf(f, "%ld %ld", &sz, &res) != 2) res = 1024;
    fclose(f);
    return (int64_t)res * (int64_t)sysconf(_SC_PAGESIZE);
#else
    return 4 * 1024 * 1024;
#endif
}

int64_t krun_file_nlink(const uint8_t *path) {
    struct stat st;
    if (lstat((const char *)path, &st) != 0) return -1;
    return (int64_t)st.st_nlink;
}

int32_t krun_file_dev_ino(const uint8_t *path, uint64_t *dev_out, uint64_t *ino_out) {
    struct stat st;
    if (stat((const char *)path, &st) != 0) return -1;
    if (dev_out) *dev_out = (uint64_t)st.st_dev;
    if (ino_out) *ino_out = (uint64_t)st.st_ino;
    return 0;
}

int32_t krun_tcp_forward_stdio(int32_t port) {
    signal(SIGPIPE, SIG_IGN);
    int s = socket(AF_INET, SOCK_STREAM, 0);
    if (s < 0) return 1;
    fcntl(s, F_SETFD, FD_CLOEXEC);
    struct sockaddr_in sa;
    memset(&sa, 0, sizeof(sa));
    sa.sin_family = AF_INET;
    sa.sin_port = htons((uint16_t)port);
    inet_pton(AF_INET, "127.0.0.1", &sa.sin_addr);
    if (connect(s, (struct sockaddr *)&sa, sizeof(sa)) != 0) {
        close(s);
        return 1;
    }
    uint8_t buf[65536];
    int stdin_eof = 0;
    for (;;) {
        struct pollfd pfds[2];
        int n = 0;
        if (!stdin_eof) { pfds[n].fd = 0; pfds[n].events = POLLIN; pfds[n].revents = 0; n++; }
        pfds[n].fd = s; pfds[n].events = POLLIN; pfds[n].revents = 0; n++;
        int pr = poll(pfds, (nfds_t)n, 5000);
        if (pr < 0) { if (errno == EINTR) continue; break; }
        if (pr == 0) continue;
        int idx = 0;
        if (!stdin_eof) {
            if (pfds[idx].revents & (POLLIN | POLLHUP)) {
                ssize_t r;
                do { r = read(0, buf, sizeof(buf)); } while (r < 0 && errno == EINTR);
                if (r <= 0) { stdin_eof = 1; shutdown(s, SHUT_WR); }
                else {
                    ssize_t off = 0;
                    while (off < r) {
                        ssize_t w = write(s, buf + off, (size_t)(r - off));
                        if (w < 0 && errno == EINTR) continue;
                        if (w <= 0) goto done;
                        off += w;
                    }
                }
            }
            idx++;
        }
        if (pfds[idx].revents & (POLLIN | POLLHUP | POLLERR)) {
            ssize_t r;
            do { r = read(s, buf, sizeof(buf)); } while (r < 0 && errno == EINTR);
            if (r <= 0) break;
            ssize_t off = 0;
            while (off < r) {
                ssize_t w = write(1, buf + off, (size_t)(r - off));
                if (w < 0 && errno == EINTR) continue;
                if (w <= 0) goto done;
                off += w;
            }
        }
    }
done:
    close(s);
    return 0;
}

int32_t krun_set_sparse_file(const uint8_t *path) { (void)path; return 0; }

int64_t krun_sparse_open(const uint8_t *path) {
    return (int64_t)open((const char *)path, O_CREAT | O_WRONLY | O_TRUNC | O_CLOEXEC, 0644);
}
int64_t krun_sparse_write(int64_t fd, const uint8_t *buf, int64_t len) {
    int64_t off = 0;
    while (off < len) {
        ssize_t w = write((int)fd, buf + off, (size_t)(len - off));
        if (w < 0 && errno == EINTR) continue;
        if (w <= 0) return -1;
        off += w;
    }
    return off;
}
int32_t krun_sparse_skip(int64_t fd, int64_t delta) {
    return (lseek((int)fd, (off_t)delta, SEEK_CUR) < 0) ? -1 : 0;
}
int32_t krun_sparse_close(int64_t fd, int64_t total_len) {
    int r = ftruncate((int)fd, (off_t)total_len);
    close((int)fd);
    return r;
}

#if defined(__APPLE__)
int32_t krun_sha256_file_hex(const uint8_t *path, uint8_t *hex_out) {
    int fd = open((const char *)path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) return -1;
    CC_SHA256_CTX ctx;
    CC_SHA256_Init(&ctx);
    uint8_t *buf = (uint8_t *)malloc(262144);
    if (!buf) { close(fd); return -1; }
    for (;;) {
        ssize_t n = read(fd, buf, 262144);
        if (n < 0) { if (errno == EINTR) continue; free(buf); close(fd); return -1; }
        if (n == 0) break;
        CC_SHA256_Update(&ctx, buf, (CC_LONG)n);
    }
    free(buf);
    close(fd);
    unsigned char dig[32];
    CC_SHA256_Final(dig, &ctx);
    static const char hx[] = "0123456789abcdef";
    for (int i = 0; i < 32; i++) {
        hex_out[i * 2] = (uint8_t)hx[(dig[i] >> 4) & 0xf];
        hex_out[i * 2 + 1] = (uint8_t)hx[dig[i] & 0xf];
    }
    return 0;
}
#else
static inline uint32_t k_rotr32(uint32_t x, uint32_t n) { return (x >> n) | (x << (32 - n)); }
static void k_sha256_block(uint32_t h[8], const uint8_t b[64]) {
    static const uint32_t K[64] = {
        0x428a2f98u,0x71374491u,0xb5c0fbcfu,0xe9b5dba5u,0x3956c25bu,0x59f111f1u,0x923f82a4u,0xab1c5ed5u,
        0xd807aa98u,0x12835b01u,0x243185beu,0x550c7dc3u,0x72be5d74u,0x80deb1feu,0x9bdc06a7u,0xc19bf174u,
        0xe49b69c1u,0xefbe4786u,0x0fc19dc6u,0x240ca1ccu,0x2de92c6fu,0x4a7484aau,0x5cb0a9dcu,0x76f988dau,
        0x983e5152u,0xa831c66du,0xb00327c8u,0xbf597fc7u,0xc6e00bf3u,0xd5a79147u,0x06ca6351u,0x14292967u,
        0x27b70a85u,0x2e1b2138u,0x4d2c6dfcu,0x53380d13u,0x650a7354u,0x766a0abbu,0x81c2c92eu,0x92722c85u,
        0xa2bfe8a1u,0xa81a664bu,0xc24b8b70u,0xc76c51a3u,0xd192e819u,0xd6990624u,0xf40e3585u,0x106aa070u,
        0x19a4c116u,0x1e376c08u,0x2748774cu,0x34b0bcb5u,0x391c0cb3u,0x4ed8aa4au,0x5b9cca4fu,0x682e6ff3u,
        0x748f82eeu,0x78a5636fu,0x84c87814u,0x8cc70208u,0x90befffau,0xa4506cebu,0xbef9a3f7u,0xc67178f2u
    };
    uint32_t w[64];
    for (int i = 0; i < 16; i++)
        w[i] = ((uint32_t)b[i*4]<<24)|((uint32_t)b[i*4+1]<<16)|((uint32_t)b[i*4+2]<<8)|((uint32_t)b[i*4+3]);
    for (int i = 16; i < 64; i++) {
        uint32_t s0 = k_rotr32(w[i-15],7) ^ k_rotr32(w[i-15],18) ^ (w[i-15] >> 3);
        uint32_t s1 = k_rotr32(w[i-2],17) ^ k_rotr32(w[i-2],19) ^ (w[i-2] >> 10);
        w[i] = w[i-16] + s0 + w[i-7] + s1;
    }
    uint32_t a=h[0],bb=h[1],c=h[2],d=h[3],e=h[4],f=h[5],g=h[6],hh=h[7];
    for (int i = 0; i < 64; i++) {
        uint32_t S1 = k_rotr32(e,6) ^ k_rotr32(e,11) ^ k_rotr32(e,25);
        uint32_t ch = (e & f) ^ ((~e) & g);
        uint32_t t1 = hh + S1 + ch + K[i] + w[i];
        uint32_t S0 = k_rotr32(a,2) ^ k_rotr32(a,13) ^ k_rotr32(a,22);
        uint32_t maj = (a & bb) ^ (a & c) ^ (bb & c);
        uint32_t t2 = S0 + maj;
        hh=g; g=f; f=e; e=d+t1; d=c; c=bb; bb=a; a=t1+t2;
    }
    h[0]+=a; h[1]+=bb; h[2]+=c; h[3]+=d; h[4]+=e; h[5]+=f; h[6]+=g; h[7]+=hh;
}
int32_t krun_sha256_file_hex(const uint8_t *path, uint8_t *hex_out) {
    int fd = open((const char *)path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) return -1;
    uint8_t *buf = (uint8_t *)malloc(262144);
    if (!buf) { close(fd); return -1; }
#if defined(__linux__)
    typedef void *(*evp_md_ctx_new_fn)(void);
    typedef void (*evp_md_ctx_free_fn)(void *);
    typedef const void *(*evp_sha256_fn)(void);
    typedef int (*evp_dig_init_fn)(void *, const void *, void *);
    typedef int (*evp_dig_upd_fn)(void *, const void *, size_t);
    typedef int (*evp_dig_fin_fn)(void *, unsigned char *, unsigned int *);
    static int ossl_init = 0;
    static evp_md_ctx_new_fn p_new = NULL;
    static evp_md_ctx_free_fn p_free = NULL;
    static evp_sha256_fn p_sha = NULL;
    static evp_dig_init_fn p_init = NULL;
    static evp_dig_upd_fn p_upd = NULL;
    static evp_dig_fin_fn p_fin = NULL;
    if (!ossl_init) {
        ossl_init = 1;
        void *dl = dlopen("libcrypto.so.3", RTLD_LAZY);
        if (!dl) dl = dlopen("libcrypto.so.1.1", RTLD_LAZY);
        if (dl) {
            p_new = (evp_md_ctx_new_fn)dlsym(dl, "EVP_MD_CTX_new");
            p_free = (evp_md_ctx_free_fn)dlsym(dl, "EVP_MD_CTX_free");
            p_sha = (evp_sha256_fn)dlsym(dl, "EVP_sha256");
            p_init = (evp_dig_init_fn)dlsym(dl, "EVP_DigestInit_ex");
            p_upd = (evp_dig_upd_fn)dlsym(dl, "EVP_DigestUpdate");
            p_fin = (evp_dig_fin_fn)dlsym(dl, "EVP_DigestFinal_ex");
        }
    }
    if (p_new && p_free && p_sha && p_init && p_upd && p_fin) {
        void *ctx = p_new();
        if (ctx && p_init(ctx, p_sha(), NULL) == 1) {
            int ok = 1;
            for (;;) {
                ssize_t n = read(fd, buf, 262144);
                if (n < 0) { if (errno == EINTR) continue; ok = 0; break; }
                if (n == 0) break;
                if (p_upd(ctx, buf, (size_t)n) != 1) { ok = 0; break; }
            }
            unsigned char dig[32];
            unsigned int dlen = 0;
            if (ok && p_fin(ctx, dig, &dlen) == 1 && dlen == 32) {
                p_free(ctx); free(buf); close(fd);
                static const char hx[] = "0123456789abcdef";
                for (int i = 0; i < 32; i++) {
                    hex_out[i*2] = (uint8_t)hx[(dig[i] >> 4) & 0xf];
                    hex_out[i*2+1] = (uint8_t)hx[dig[i] & 0xf];
                }
                return 0;
            }
        }
        if (ctx) p_free(ctx);
        lseek(fd, 0, SEEK_SET);
    }
#endif
    uint32_t h[8] = {0x6a09e667u,0xbb67ae85u,0x3c6ef372u,0xa54ff53au,0x510e527fu,0x9b05688cu,0x1f83d9abu,0x5be0cd19u};
    uint8_t tail[128];
    size_t tlen = 0;
    uint64_t total = 0;
    for (;;) {
        ssize_t n = read(fd, buf, 262144);
        if (n < 0) { if (errno == EINTR) continue; free(buf); close(fd); return -1; }
        if (n == 0) break;
        total += (uint64_t)n;
        size_t off = 0;
        if (tlen > 0) {
            size_t need = 64 - tlen;
            size_t take = (size_t)n < need ? (size_t)n : need;
            memcpy(tail + tlen, buf, take);
            tlen += take; off += take;
            if (tlen == 64) { k_sha256_block(h, tail); tlen = 0; }
        }
        while (off + 64 <= (size_t)n) { k_sha256_block(h, buf + off); off += 64; }
        if (off < (size_t)n) { tlen = (size_t)n - off; memcpy(tail, buf + off, tlen); }
    }
    free(buf);
    close(fd);
    tail[tlen++] = 0x80;
    if (tlen > 56) { memset(tail + tlen, 0, 64 - tlen); k_sha256_block(h, tail); tlen = 0; }
    memset(tail + tlen, 0, 56 - tlen);
    uint64_t bits = total * 8ULL;
    for (int i = 0; i < 8; i++) tail[56 + i] = (uint8_t)(bits >> (56 - i * 8));
    k_sha256_block(h, tail);
    static const char hx[] = "0123456789abcdef";
    for (int i = 0; i < 8; i++) {
        for (int j = 0; j < 4; j++) {
            uint8_t v = (uint8_t)(h[i] >> (24 - j * 8));
            hex_out[(i*4+j)*2] = (uint8_t)hx[(v >> 4) & 0xf];
            hex_out[(i*4+j)*2+1] = (uint8_t)hx[v & 0xf];
        }
    }
    return 0;
}
#endif

int32_t krun_chmod_path(const uint8_t *path, uint32_t mode) {
    return chmod((const char *)path, (mode_t)mode);
}
int32_t krun_symlink_path(const uint8_t *target, const uint8_t *linkpath) {
    unlink((const char *)linkpath);
    return symlink((const char *)target, (const char *)linkpath);
}
int32_t krun_link_path(const uint8_t *target, const uint8_t *linkpath) {
    unlink((const char *)linkpath);
    return link((const char *)target, (const char *)linkpath);
}
int32_t krun_lchown_path(const uint8_t *path, uint32_t uid, uint32_t gid) {
    return lchown((const char *)path, (uid_t)uid, (gid_t)gid);
}
int64_t krun_file_size_bytes(const uint8_t *path) {
    struct stat st;
    if (stat((const char *)path, &st) != 0) return 0;
    return (int64_t)st.st_size;
}
int32_t krun_timestamp_rfc3339_ns(uint8_t *out, int64_t cap) {
    if (!out || cap < 32) return -1;
    struct timespec ts;
    clock_gettime(CLOCK_REALTIME, &ts);
    struct tm tm_utc;
    gmtime_r(&ts.tv_sec, &tm_utc);
    int n = snprintf((char *)out, (size_t)cap, "%04d-%02d-%02dT%02d:%02d:%02d.%09ldZ",
                     tm_utc.tm_year + 1900, tm_utc.tm_mon + 1, tm_utc.tm_mday,
                     tm_utc.tm_hour, tm_utc.tm_min, tm_utc.tm_sec, (long)ts.tv_nsec);
    return (n > 0 && n < cap) ? n : -1;
}
int32_t krun_socket_set_timeouts(int32_t fd, int32_t rcv_ms, int32_t snd_ms) {
    signal(SIGPIPE, SIG_IGN);
    if (fd < 0) return -1;
    struct timeval tv;
    if (rcv_ms >= 0) {
        tv.tv_sec = rcv_ms / 1000;
        tv.tv_usec = (rcv_ms % 1000) * 1000;
        setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    }
    if (snd_ms >= 0) {
        tv.tv_sec = snd_ms / 1000;
        tv.tv_usec = (snd_ms % 1000) * 1000;
        setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
    }
    return 0;
}

static int krun_private_dir(int fd) {
    struct stat st;
    return fd >= 0 && !fstat(fd,&st) && st.st_uid==geteuid() && (st.st_mode & 0777)==0700;
}

/* The public IP link can change owners. The directory name includes the
 * immutable sandbox id so a delayed teardown cannot remove its successor. */
static int krun_route_at(int parent, const char *name, int action) {
    char ip[9]={0}, target[42]={0};
    memcpy(ip,name,8);
    if (action==1) {
        if (mkdirat(parent,name,0700)) return -errno;
        if (symlinkat(name,parent,ip)) {
            int rc=-errno;
            unlinkat(parent,name,AT_REMOVEDIR);
            return rc;
        }
        return 0;
    }
    ssize_t nlink=readlinkat(parent,ip,target,sizeof(target)-1);
    if (nlink<0 && errno!=ENOENT) return -errno;
    int owned=nlink==40 && !memcmp(target,name,40);
    if (action==0 && !owned) return -EINVAL;
    if (action==2 && owned && unlinkat(parent,ip,0)) return -errno;
    int fd=openat(parent,name,O_RDONLY|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC);
    if (fd < 0) return errno == ENOENT && action == 2 ? 0 : -errno;
    if (!krun_private_dir(fd)) { close(fd); return -EPERM; }
    if (action==0) { close(fd); return 0; }
    struct stat st;
    DIR *dir = fdopendir(fd);
    if (!dir) { close(fd); return -errno; }
    struct dirent *de;
    int result = 0;
    while ((de=readdir(dir))) {
        const char *name = de->d_name;
        if (!strcmp(name,".") || !strcmp(name,"..")) continue;
        size_t n = strspn(name+1,"0123456789");
        int lock = (*name=='u'||*name=='t') && n>0 && n<=5 && !strcmp(name+1+n,".lock");
        if (fstatat(fd,name,&st,AT_SYMLINK_NOFOLLOW) ||
            !(S_ISSOCK(st.st_mode) || (lock && S_ISREG(st.st_mode))) ||
            unlinkat(fd,name,0)) { result = -EIO; break; }
    }
    closedir(dir);
    if (result) return result;
    return unlinkat(parent,name,AT_REMOVEDIR)==0 ? 0 : -errno;
}

int32_t krun_pod_dir(const uint8_t *raw, int32_t action) {
    const char *path=(const char *)raw;
    const char *hex="0123456789abcdef";
    if (!path || action<0 || action>2 || strlen(path)!=79 || strncmp(path,"/tmp/knix-pod-",14) ||
        strspn(path+14,hex)!=24 || path[38]!='/' || strspn(path+39,hex)!=40) return -EINVAL;
    char root[39]={0};
    memcpy(root,path,38);
    if (action==1 && mkdir(root,0700) && errno!=EEXIST) return -errno;
    int parent=open(root,O_RDONLY|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC);
    if (parent<0) return action==2 && errno==ENOENT ? 0 : -errno;
    if (!krun_private_dir(parent)) { close(parent); return -EPERM; }
    int rc=krun_route_at(parent,path+39,action);
    close(parent);
    if (action!=0 && rmdir(root) && errno!=ENOTEMPTY && errno!=EEXIST && errno!=ENOENT && !rc)
        return -errno;
    return rc;
}

static void krun_pod_addr(struct sockaddr_un *addr, const char *dir, char proto, int port) {
    memset(addr,0,sizeof(*addr));
    addr->sun_family=AF_UNIX;
    snprintf(addr->sun_path,sizeof(addr->sun_path),"%s/%c%d",dir,proto,port);
#if defined(__APPLE__)
    addr->sun_len=sizeof(*addr);
#endif
}

typedef struct {
    int cfd;
    char pod_dir[80];
    int target_port;
} KrunTcpConnArg;

static void *krun_tcp_conn_thread(void *arg) {
    KrunTcpConnArg *ca = (KrunTcpConnArg *)arg;
    int cfd = ca->cfd;
    int tfd = socket(AF_UNIX, SOCK_STREAM, 0);
    if (tfd < 0) { close(cfd); free(ca); return NULL; }
    fcntl(tfd, F_SETFD, FD_CLOEXEC);
#if defined(__APPLE__)
    int nosig = 1;
    setsockopt(cfd, SOL_SOCKET, SO_NOSIGPIPE, &nosig, sizeof(nosig));
    setsockopt(tfd, SOL_SOCKET, SO_NOSIGPIPE, &nosig, sizeof(nosig));
#endif
    struct sockaddr_un dst;
    krun_pod_addr(&dst,ca->pod_dir,'t',ca->target_port);
    if (connect(tfd, (struct sockaddr *)&dst, sizeof(dst)) != 0) {
        close(tfd); close(cfd); free(ca); return NULL;
    }
    free(ca);
    uint8_t buf[32768];
    int c_eof = 0, t_eof = 0;
    while (!c_eof || !t_eof) {
        struct pollfd pfds[2];
        int n = 0, ci = -1, ti = -1;
        if (!c_eof) { ci = n; pfds[n].fd = cfd; pfds[n].events = POLLIN; pfds[n].revents = 0; n++; }
        if (!t_eof) { ti = n; pfds[n].fd = tfd; pfds[n].events = POLLIN; pfds[n].revents = 0; n++; }
        if (n == 0) break;
        int pr = poll(pfds, (nfds_t)n, 5000);
        if (pr < 0) { if (errno == EINTR) continue; break; }
        if (pr == 0) continue;
        if (ci >= 0 && (pfds[ci].revents & (POLLIN | POLLHUP | POLLERR))) {
            ssize_t r;
            do { r = read(cfd, buf, sizeof(buf)); } while (r < 0 && errno == EINTR);
            if (r <= 0) { c_eof = 1; shutdown(tfd, SHUT_WR); }
            else {
                ssize_t off = 0;
                while (off < r) {
                    ssize_t w = send(tfd, buf + off, (size_t)(r - off),
#if defined(MSG_NOSIGNAL)
                        MSG_NOSIGNAL
#else
                        0
#endif
                    );
                    if (w < 0 && errno == EINTR) continue;
                    if (w <= 0) { c_eof = 1; t_eof = 1; break; }
                    off += w;
                }
            }
        }
        if (ti >= 0 && (pfds[ti].revents & (POLLIN | POLLHUP | POLLERR))) {
            ssize_t r;
            do { r = read(tfd, buf, sizeof(buf)); } while (r < 0 && errno == EINTR);
            if (r <= 0) { t_eof = 1; shutdown(cfd, SHUT_WR); }
            else {
                ssize_t off = 0;
                while (off < r) {
                    ssize_t w = send(cfd, buf + off, (size_t)(r - off),
#if defined(MSG_NOSIGNAL)
                        MSG_NOSIGNAL
#else
                        0
#endif
                    );
                    if (w < 0 && errno == EINTR) continue;
                    if (w <= 0) { c_eof = 1; t_eof = 1; break; }
                    off += w;
                }
            }
        }
    }
    close(tfd);
    close(cfd);
    return NULL;
}

typedef struct {
    int used;
    int lfd;
    int stop_pipe[2];
    char pod_dir[80];
    int target_port;
    pthread_t thr;
} KrunTcpProxySlot;

#define KRUN_MAX_PROXIES 128
static KrunTcpProxySlot g_proxies[KRUN_MAX_PROXIES];
static pthread_mutex_t g_proxy_mu = PTHREAD_MUTEX_INITIALIZER;

static void *krun_tcp_proxy_loop(void *arg) {
    KrunTcpProxySlot *slot = (KrunTcpProxySlot *)arg;
    for (;;) {
        struct pollfd pfds[2];
        pfds[0].fd = slot->stop_pipe[0]; pfds[0].events = POLLIN; pfds[0].revents = 0;
        pfds[1].fd = slot->lfd;          pfds[1].events = POLLIN; pfds[1].revents = 0;
        int pr = poll(pfds, 2, 1000);
        if (pr < 0) { if (errno == EINTR) continue; break; }
        if (pfds[0].revents & (POLLIN | POLLHUP | POLLERR)) break;
        if (pfds[1].revents & POLLIN) {
            int cfd = accept(slot->lfd, NULL, NULL);
            if (cfd >= 0) {
                int cfl = fcntl(cfd, F_GETFL);
                if (cfl >= 0) fcntl(cfd, F_SETFL, cfl & ~O_NONBLOCK);
                fcntl(cfd, F_SETFD, FD_CLOEXEC);
                KrunTcpConnArg *ca = (KrunTcpConnArg *)calloc(1, sizeof(KrunTcpConnArg));
                if (ca) {
                    ca->cfd = cfd;
                    snprintf(ca->pod_dir, sizeof(ca->pod_dir), "%s", slot->pod_dir);
                    ca->target_port = slot->target_port;
                    pthread_t ct;
                    pthread_attr_t attr;
                    pthread_attr_init(&attr);
                    pthread_attr_setdetachstate(&attr, PTHREAD_CREATE_DETACHED);
                    if (pthread_create(&ct, &attr, krun_tcp_conn_thread, ca) != 0) {
                        close(cfd); free(ca);
                    }
                    pthread_attr_destroy(&attr);
                } else {
                    close(cfd);
                }
            }
        }
    }
    return NULL;
}

int64_t krun_tcp_proxy_start(const uint8_t *host_ip, int32_t host_port,
                             const uint8_t *pod_dir, int32_t target_port) {
    if (!pod_dir || host_port <= 0 || host_port > 65535 || target_port <= 0 || target_port > 65535) return -EINVAL;
    int lfd = socket(AF_INET, SOCK_STREAM, 0);
    if (lfd < 0) return -errno;
    int one = 1;
    setsockopt(lfd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
    struct sockaddr_in sa;
    memset(&sa, 0, sizeof(sa));
    sa.sin_family = AF_INET;
    sa.sin_port = htons((uint16_t)host_port);
    const char *hip = (host_ip && host_ip[0]) ? (const char *)host_ip : "0.0.0.0";
    if (inet_pton(AF_INET, hip, &sa.sin_addr) != 1) { close(lfd); return -EINVAL; }
    if (bind(lfd, (struct sockaddr *)&sa, sizeof(sa)) != 0) { int e = errno; close(lfd); return -e; }
    if (listen(lfd, 128) != 0) { int e = errno; close(lfd); return -e; }
    krun_set_nb_cloexec(lfd);

    pthread_mutex_lock(&g_proxy_mu);
    int idx = -1;
    for (int i = 0; i < KRUN_MAX_PROXIES; i++) {
        if (!g_proxies[i].used) { idx = i; break; }
    }
    if (idx < 0) { pthread_mutex_unlock(&g_proxy_mu); close(lfd); return -ENOMEM; }
    KrunTcpProxySlot *s = &g_proxies[idx];
    memset(s, 0, sizeof(*s));
    if (pipe(s->stop_pipe) != 0) { int e = errno; pthread_mutex_unlock(&g_proxy_mu); close(lfd); return -e; }
    krun_set_nb_cloexec(s->stop_pipe[0]);
    krun_set_nb_cloexec(s->stop_pipe[1]);
    s->used = 1;
    s->lfd = lfd;
    snprintf(s->pod_dir, sizeof(s->pod_dir), "%s", (const char *)pod_dir);
    s->target_port = target_port;
    if (pthread_create(&s->thr, NULL, krun_tcp_proxy_loop, s) != 0) {
        int e = errno;
        close(s->stop_pipe[0]); close(s->stop_pipe[1]); close(lfd);
        s->used = 0;
        pthread_mutex_unlock(&g_proxy_mu);
        return -e;
    }
    pthread_mutex_unlock(&g_proxy_mu);
    return (int64_t)(idx + 1);
}

int32_t krun_tcp_proxy_stop(int64_t handle) {
    if (handle <= 0 || handle > KRUN_MAX_PROXIES) return -1;
    pthread_mutex_lock(&g_proxy_mu);
    KrunTcpProxySlot *s = &g_proxies[handle - 1];
    if (!s->used) { pthread_mutex_unlock(&g_proxy_mu); return 0; }
    uint8_t b = 1;
    ssize_t _w = write(s->stop_pipe[1], &b, 1); (void)_w;
    pthread_t thr = s->thr;
    pthread_mutex_unlock(&g_proxy_mu);
    pthread_join(thr, NULL);
    pthread_mutex_lock(&g_proxy_mu);
    if (s->lfd >= 0) close(s->lfd);
    if (s->stop_pipe[0] >= 0) close(s->stop_pipe[0]);
    if (s->stop_pipe[1] >= 0) close(s->stop_pipe[1]);
    memset(s, 0, sizeof(*s));
    pthread_mutex_unlock(&g_proxy_mu);
    return 0;
}

/* ── Enterprise GA Unix/TCP/UDP/CSPRNG/Async-Fork Primitives ── */

int32_t krun_getuid(void) { return (int32_t)getuid(); }
void krun_fast_exit(int32_t code) {
#if defined(K_COVERAGE_BUILD) && defined(__clang__)
    extern int __llvm_profile_write_file(void);
    __llvm_profile_write_file();
#elif defined(K_COVERAGE_BUILD) && defined(__GNUC__)
    extern void __gcov_dump(void);
    __gcov_dump();
#endif
    _exit(code);
}

int32_t krun_unix_peer_cred(int32_t fd, int32_t *uid_out, int32_t *gid_out, int32_t *pid_out) {
    if (uid_out) *uid_out = -1;
    if (gid_out) *gid_out = -1;
    if (pid_out) *pid_out = -1;
    if (fd < 0) return -EINVAL;
#if defined(__linux__)
    struct ucred cred;
    socklen_t len = (socklen_t)sizeof(cred);
    if (getsockopt(fd, SOL_SOCKET, SO_PEERCRED, &cred, &len) != 0) return -errno;
    if (uid_out) *uid_out = (int32_t)cred.uid;
    if (gid_out) *gid_out = (int32_t)cred.gid;
    if (pid_out) *pid_out = (int32_t)cred.pid;
    return 0;
#elif defined(__APPLE__)
    uid_t eu = 0; gid_t eg = 0;
    if (getpeereid(fd, &eu, &eg) != 0) return -errno;
    pid_t pid = -1;
    socklen_t plen = (socklen_t)sizeof(pid);
    (void)getsockopt(fd, SOL_LOCAL, LOCAL_PEERPID, &pid, &plen);
    if (uid_out) *uid_out = (int32_t)eu;
    if (gid_out) *gid_out = (int32_t)eg;
    if (pid_out) *pid_out = (int32_t)pid;
    return 0;
#else
    return -ENOSYS;
#endif
}

int32_t krun_random_hex(uint8_t *out, int64_t hex_len) {
    if (!out || hex_len <= 0 || (hex_len & 1) != 0 || hex_len > 256) return -EINVAL;
    int64_t nbytes = hex_len / 2;
    uint8_t raw[128];
#if defined(__APPLE__)
    arc4random_buf(raw, (size_t)nbytes);
#elif defined(__linux__)
    int64_t got = 0;
    while (got < nbytes) {
        ssize_t r = syscall(SYS_getrandom, raw + got, (size_t)(nbytes - got), 0);
        if (r > 0) { got += r; continue; }
        if (r < 0 && errno == EINTR) continue;
        int fd = open("/dev/urandom", O_RDONLY);
        if (fd < 0) return -errno;
        while (got < nbytes) {
            ssize_t u = read(fd, raw + got, (size_t)(nbytes - got));
            if (u <= 0) { close(fd); return -EIO; }
            got += u;
        }
        close(fd);
        break;
    }
#else
    int fd = open("/dev/urandom", O_RDONLY);
    if (fd < 0) return -errno;
    ssize_t u = read(fd, raw, (size_t)nbytes);
    close(fd);
    if (u != nbytes) return -EIO;
#endif
    static const char hx[] = "0123456789abcdef";
    for (int64_t i = 0; i < nbytes; i++) {
        out[i * 2] = (uint8_t)hx[(raw[i] >> 4) & 0x0f];
        out[i * 2 + 1] = (uint8_t)hx[raw[i] & 0x0f];
    }
    return 0;
}

int32_t krun_tcp_listen(const uint8_t *bind_ip, int32_t port, int32_t *actual_port_out) {
    if (port < 0 || port > 65535) return -EINVAL;
    int lfd = socket(AF_INET, SOCK_STREAM, 0);
    if (lfd < 0) return -errno;
    int one = 1;
    setsockopt(lfd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
    struct sockaddr_in sa;
    memset(&sa, 0, sizeof(sa));
    sa.sin_family = AF_INET;
    sa.sin_port = htons((uint16_t)port);
    const char *hip = (bind_ip && bind_ip[0]) ? (const char *)bind_ip : "127.0.0.1";
    if (inet_pton(AF_INET, hip, &sa.sin_addr) != 1) { close(lfd); return -EINVAL; }
    if (bind(lfd, (struct sockaddr *)&sa, sizeof(sa)) != 0) { int e = errno; close(lfd); return -e; }
    if (listen(lfd, 128) != 0) { int e = errno; close(lfd); return -e; }
    socklen_t slen = (socklen_t)sizeof(sa);
    if (getsockname(lfd, (struct sockaddr *)&sa, &slen) == 0 && actual_port_out) {
        *actual_port_out = (int32_t)ntohs(sa.sin_port);
    }
    krun_set_nb_cloexec(lfd);
    return lfd;
}

int32_t krun_tcp_connect(const uint8_t *ip, int32_t port) {
    if (!ip || port <= 0 || port > 65535) return -EINVAL;
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) return -errno;
    struct timeval tv = { 5, 0 };
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
    struct sockaddr_in sa;
    memset(&sa, 0, sizeof(sa));
    sa.sin_family = AF_INET;
    sa.sin_port = htons((uint16_t)port);
    if (inet_pton(AF_INET, (const char *)ip, &sa.sin_addr) != 1) { close(fd); return -EINVAL; }
    if (connect(fd, (struct sockaddr *)&sa, sizeof(sa)) != 0) { int e = errno; close(fd); return -e; }
    return fd;
}

int32_t krun_async_fork_pipe(int32_t keep_fd, int32_t *read_fd_out, int32_t *write_fd_out) {
    int p[2];
    if (pipe(p) != 0) return -errno;
    pid_t pid = fork();
    if (pid < 0) { int e = errno; close(p[0]); close(p[1]); return -e; }
    if (pid == 0) {
        close(p[0]);
        g_broker_wake[0] = -1; g_broker_wake[1] = -1; g_broker_lifecycle = 0;
#if defined(__APPLE__)
        g_reaper_wfd = -1; g_reaper_pid = -1;
#endif
        long max_fd = sysconf(_SC_OPEN_MAX);
        if (max_fd < 256) max_fd = 256;
        if (max_fd > 4096) max_fd = 4096;
        for (int fd = 3; fd < (int)max_fd; fd++) {
            if (fd != p[1] && fd != keep_fd) close(fd);
        }
        if (read_fd_out) *read_fd_out = -1;
        if (write_fd_out) *write_fd_out = p[1];
        return 0;
    }
    close(p[1]);
    krun_set_nb_cloexec(p[0]);
    if (read_fd_out) *read_fd_out = p[0];
    if (write_fd_out) *write_fd_out = -1;
    return (int32_t)pid;
}

int32_t krun_waitpid_nonblock(int32_t pid, int32_t *exit_code_out) {
    if (pid == 0 || pid < -1) return -1;
    int st = 0;
    pid_t r = waitpid((pid_t)pid, &st, WNOHANG);
    if (pid == -1 && r < 0) return 0;
    if (r == 0) return 0;
    if (r < 0) { if (exit_code_out) *exit_code_out = 0; return 1; }
    if (exit_code_out) {
        if (WIFEXITED(st)) *exit_code_out = WEXITSTATUS(st);
        else if (WIFSIGNALED(st)) *exit_code_out = 128 + WTERMSIG(st);
        else *exit_code_out = 1;
    }
    return 1;
}

/* UDP hostPort to the private sandbox datagram socket. */
#define KRUN_MAX_UDP_PROXIES 128
typedef struct {
    int used;
    int ufd;
    int host_port;
    int stop_pipe[2];
    char pod_dir[80];
    int target_port;
    pthread_t thr;
} KrunUdpProxySlot;

static pthread_mutex_t g_udp_proxy_mu = PTHREAD_MUTEX_INITIALIZER;
static KrunUdpProxySlot g_udp_proxies[KRUN_MAX_UDP_PROXIES];

typedef struct {
    int active;
    struct sockaddr_in client;
    int bfd;
    int port_lock;
    time_t last_seen;
    struct sockaddr_un source;
} KrunUdpSession;

static void krun_udp_session_close(KrunUdpSession *session) {
    close(session->bfd);
    unlink(session->source.sun_path);
    close(session->port_lock);
    session->active=0;
}

static void *krun_udp_proxy_loop(void *arg) {
    KrunUdpProxySlot *s = (KrunUdpProxySlot *)arg;
    struct sockaddr_un tgt;
    krun_pod_addr(&tgt,s->pod_dir,'u',s->target_port);
    KrunUdpSession sess[16];
    memset(sess, 0, sizeof(sess));
    uint8_t buf[65536];
    for (;;) {
        struct pollfd pfds[18];
        int pmap[18];
        int n = 0;
        pfds[n].fd = s->stop_pipe[0]; pfds[n].events = POLLIN; pfds[n].revents = 0; pmap[n++] = -1;
        pfds[n].fd = s->ufd; pfds[n].events = POLLIN; pfds[n].revents = 0; pmap[n++] = -2;
        for (int i = 0; i < 16; i++) {
            if (sess[i].active) {
                pfds[n].fd = sess[i].bfd; pfds[n].events = POLLIN; pfds[n].revents = 0; pmap[n++] = i;
            }
        }
        int pr = poll(pfds, (nfds_t)n, 1000);
        if (pr < 0) { if (errno == EINTR) continue; break; }
        time_t now = time(NULL);
        if (pr == 0) {
            for (int i = 0; i < 16; i++) {
                if (sess[i].active && now - sess[i].last_seen > 60) {
                    krun_udp_session_close(&sess[i]);
                }
            }
            continue;
        }
        if (pfds[0].revents & (POLLIN | POLLHUP | POLLERR)) break;
        if (pfds[1].revents & POLLIN) {
            struct sockaddr_in cli;
            socklen_t clen = (socklen_t)sizeof(cli);
            ssize_t r = recvfrom(s->ufd, buf, sizeof(buf), 0, (struct sockaddr *)&cli, &clen);
            if (r > 0) {
                int slot = -1, oldest = 0;
                for (int i = 0; i < 16; i++) {
                    if (sess[i].active && sess[i].client.sin_addr.s_addr == cli.sin_addr.s_addr &&
                        sess[i].client.sin_port == cli.sin_port) { slot = i; break; }
                    if (!sess[i].active && slot < 0) slot = i;
                    if (sess[i].last_seen < sess[oldest].last_seen) oldest = i;
                }
                if (slot < 0) { krun_udp_session_close(&sess[oldest]); slot = oldest; }
                if (!sess[slot].active) {
                    int bfd = socket(AF_UNIX, SOCK_DGRAM, 0);
                    if (bfd >= 0) {
                        krun_set_nb_cloexec(bfd);
                        int bound = 0;
                        for (int attempt=0;attempt<128;attempt++) {
                            int port = 49152 + ((unsigned)(s->host_port + slot + attempt*17) % 16384);
                            krun_pod_addr(&sess[slot].source,s->pod_dir,'u',port);
                            char path[128];
                            snprintf(path,sizeof(path),"%s.lock",sess[slot].source.sun_path);
                            int lock=open(path,O_RDWR|O_CREAT|O_CLOEXEC|O_NOFOLLOW,0600);
                            if (lock<0) break;
                            if (flock(lock,LOCK_EX|LOCK_NB)) { close(lock); continue; }
                            unlink(sess[slot].source.sun_path);
                            if (bind(bfd,(struct sockaddr *)&sess[slot].source,sizeof(sess[slot].source))) {
                                close(lock); break;
                            }
                            sess[slot].port_lock=lock;
                            bound=1;
                            break;
                        }
                        if (!bound) { close(bfd); continue; }
                        sess[slot].active = 1;
                        sess[slot].client = cli;
                        sess[slot].bfd = bfd;
                    }
                }
                if (sess[slot].active) {
                    sess[slot].last_seen = now;
                    ssize_t _w = sendto(sess[slot].bfd, buf, (size_t)r, 0, (struct sockaddr *)&tgt, sizeof(tgt)); (void)_w;
                }
            }
        }
        for (int k = 2; k < n; k++) {
            if (pfds[k].revents & POLLIN) {
                int idx = pmap[k];
                ssize_t r = recv(sess[idx].bfd, buf, sizeof(buf), 0);
                if (r > 0) {
                    sess[idx].last_seen = now;
                    ssize_t _w = sendto(s->ufd, buf, (size_t)r, 0, (struct sockaddr *)&sess[idx].client, sizeof(sess[idx].client)); (void)_w;
                }
            }
        }
    }
    for (int i = 0; i < 16; i++) { if (sess[i].active) krun_udp_session_close(&sess[i]); }
    return NULL;
}

int64_t krun_udp_proxy_start(const uint8_t *host_ip, int32_t host_port,
                             const uint8_t *pod_dir, int32_t target_port) {
    if (!pod_dir || host_port <= 0 || host_port > 65535 || target_port <= 0 || target_port > 65535) return -EINVAL;
    int ufd = socket(AF_INET, SOCK_DGRAM, 0);
    if (ufd < 0) return -errno;
    int one = 1;
    setsockopt(ufd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
    struct sockaddr_in sa;
    memset(&sa, 0, sizeof(sa));
    sa.sin_family = AF_INET;
    sa.sin_port = htons((uint16_t)host_port);
    const char *hip = (host_ip && host_ip[0]) ? (const char *)host_ip : "0.0.0.0";
    if (inet_pton(AF_INET, hip, &sa.sin_addr) != 1) { close(ufd); return -EINVAL; }
    if (bind(ufd, (struct sockaddr *)&sa, sizeof(sa)) != 0) { int e = errno; close(ufd); return -e; }
    krun_set_nb_cloexec(ufd);
    pthread_mutex_lock(&g_udp_proxy_mu);
    int idx = -1;
    for (int i = 0; i < KRUN_MAX_UDP_PROXIES; i++) {
        if (!g_udp_proxies[i].used) { idx = i; break; }
    }
    if (idx < 0) { pthread_mutex_unlock(&g_udp_proxy_mu); close(ufd); return -ENOMEM; }
    KrunUdpProxySlot *s = &g_udp_proxies[idx];
    memset(s, 0, sizeof(*s));
    if (pipe(s->stop_pipe) != 0) { int e = errno; pthread_mutex_unlock(&g_udp_proxy_mu); close(ufd); return -e; }
    krun_set_nb_cloexec(s->stop_pipe[0]);
    krun_set_nb_cloexec(s->stop_pipe[1]);
    s->used = 1;
    s->ufd = ufd;
    s->host_port = host_port;
    snprintf(s->pod_dir, sizeof(s->pod_dir), "%s", (const char *)pod_dir);
    s->target_port = target_port;
    if (pthread_create(&s->thr, NULL, krun_udp_proxy_loop, s) != 0) {
        int e = errno;
        close(s->stop_pipe[0]); close(s->stop_pipe[1]); close(ufd);
        s->used = 0;
        pthread_mutex_unlock(&g_udp_proxy_mu);
        return -e;
    }
    pthread_mutex_unlock(&g_udp_proxy_mu);
    return (int64_t)(idx + 1);
}

// A CRI daemon has one private Pod network. Only the operator chooses
// the upstream loopback port. A fresh connected socket scopes each reply.
static struct {
    int running, fd, tfd, lock, fd2, tfd2, lock2, stop[2];
    struct sockaddr_in upstream;
    struct sockaddr_un local, tcp_local, local2, tcp_local2;
    char dir2[80], alias2[80];
    pthread_t thread;
} dns_bridge;

static void *krun_dns_tcp_conn(void *arg) {
    int cfd = (int)(intptr_t)arg;
    int fl = fcntl(cfd, F_GETFL, 0);
    if (fl >= 0 && (fl & O_NONBLOCK)) fcntl(cfd, F_SETFL, fl & ~O_NONBLOCK);
    int ufd = socket(AF_INET, SOCK_STREAM, 0);
    if (ufd < 0) { close(cfd); return NULL; }
    fcntl(ufd, F_SETFD, FD_CLOEXEC);
#if defined(__APPLE__)
    int nosig = 1;
    setsockopt(cfd, SOL_SOCKET, SO_NOSIGPIPE, &nosig, sizeof(nosig));
    setsockopt(ufd, SOL_SOCKET, SO_NOSIGPIPE, &nosig, sizeof(nosig));
#endif
    if (connect(ufd, (struct sockaddr *)&dns_bridge.upstream, sizeof(dns_bridge.upstream)) != 0) {
        close(ufd); close(cfd); return NULL;
    }
    uint8_t buf[8192];
    int c_eof = 0, u_eof = 0;
    while (!c_eof || !u_eof) {
        struct pollfd pfds[2];
        int n = 0, ci = -1, ui = -1;
        if (!c_eof) { ci = n; pfds[n].fd = cfd; pfds[n].events = POLLIN; pfds[n].revents = 0; n++; }
        if (!u_eof) { ui = n; pfds[n].fd = ufd; pfds[n].events = POLLIN; pfds[n].revents = 0; n++; }
        if (n == 0) break;
        int pr = poll(pfds, (nfds_t)n, 3000);
        if (pr < 0) { if (errno == EINTR) continue; break; }
        if (pr == 0) break;
        if (ci >= 0 && (pfds[ci].revents & (POLLIN | POLLHUP | POLLERR))) {
            ssize_t r;
            do { r = read(cfd, buf, sizeof(buf)); } while (r < 0 && errno == EINTR);
            if (r <= 0) { c_eof = 1; shutdown(ufd, SHUT_WR); }
            else {
                ssize_t off = 0;
                while (off < r) {
                    ssize_t w = send(ufd, buf + off, (size_t)(r - off),
#if defined(MSG_NOSIGNAL)
                        MSG_NOSIGNAL
#else
                        0
#endif
                    );
                    if (w < 0 && errno == EINTR) continue;
                    if (w <= 0) { c_eof = 1; u_eof = 1; break; }
                    off += w;
                }
            }
        }
        if (ui >= 0 && (pfds[ui].revents & (POLLIN | POLLHUP | POLLERR))) {
            ssize_t r;
            do { r = read(ufd, buf, sizeof(buf)); } while (r < 0 && errno == EINTR);
            if (r <= 0) { u_eof = 1; shutdown(cfd, SHUT_WR); }
            else {
                ssize_t off = 0;
                while (off < r) {
                    ssize_t w = send(cfd, buf + off, (size_t)(r - off),
#if defined(MSG_NOSIGNAL)
                        MSG_NOSIGNAL
#else
                        0
#endif
                    );
                    if (w < 0 && errno == EINTR) continue;
                    if (w <= 0) { c_eof = 1; u_eof = 1; break; }
                    off += w;
                }
            }
        }
    }
    close(ufd);
    close(cfd);
    return NULL;
}

static void krun_dns_udp_one(int sock, const char *local_path) {
    struct sockaddr_un client={0};
    socklen_t len=sizeof(client);
    uint8_t buf[4097];
    ssize_t n=recvfrom(sock,buf,sizeof(buf),0,(void*)&client,&len);
    if (n>=17 && n<=4096 && len<=sizeof(client) && !(buf[2]&0xfa) &&
        buf[4]==0 && buf[5]==1 && !memcmp(client.sun_path,local_path,39)) {
        client.sun_path[sizeof(client.sun_path)-1]=0;
        const char *name=client.sun_path+39;
        size_t digits=0;
        if (strspn(name,"0123456789abcdef")==40 && !strncmp(name+40,"/u",2)) {
            digits=strspn(name+42,"0123456789");
        }
        if (digits && digits<=5 && !name[42+digits]) {
            int fd=socket(AF_INET,SOCK_DGRAM,0);
            if (fd>=0) {
                krun_set_nb_cloexec(fd);
                uint8_t hi=buf[0],lo=buf[1];
                if (!connect(fd,(void*)&dns_bridge.upstream,sizeof(dns_bridge.upstream)) &&
                    send(fd,buf,n,0)==n) {
                    struct pollfd up[2]={{dns_bridge.stop[0],POLLIN,0},{fd,POLLIN,0}};
                    if (poll(up,2,500)>0 && (up[1].revents&POLLIN)) {
                        n=recv(fd,buf,sizeof(buf),0);
                        if (n>=12 && n<=4096 && buf[0]==hi && buf[1]==lo && (buf[2]&128))
                            (void)sendto(sock,buf,n,0,(void*)&client,len);
                    }
                }
                close(fd);
            }
        }
    }
}

static void krun_dns_tcp_accept(int lfd) {
    for (;;) {
        int cfd=accept(lfd,NULL,NULL);
        if (cfd<0) break;
        fcntl(cfd,F_SETFD,FD_CLOEXEC);
        pthread_t thr;
        pthread_attr_t attr;
        pthread_attr_init(&attr);
        pthread_attr_setdetachstate(&attr,PTHREAD_CREATE_DETACHED);
        if (pthread_create(&thr,&attr,krun_dns_tcp_conn,(void*)(intptr_t)cfd)!=0) close(cfd);
        pthread_attr_destroy(&attr);
    }
}

static void *krun_dns_loop(void *unused) {
    (void)unused;
    struct pollfd p[5] = {
        {dns_bridge.stop[0],POLLIN,0},
        {dns_bridge.fd,POLLIN,0},
        {dns_bridge.tfd,POLLIN,0},
        {dns_bridge.fd2,POLLIN,0},
        {dns_bridge.tfd2,POLLIN,0}
    };
    for (;;) {
        for (int i=0;i<5;i++) p[i].revents=0;
        if (poll(p,5,-1)<0) { if (errno==EINTR) continue; break; }
        if (p[0].revents) break;
        if (p[1].revents&POLLIN) krun_dns_udp_one(dns_bridge.fd,dns_bridge.local.sun_path);
        if (p[2].revents&POLLIN) krun_dns_tcp_accept(dns_bridge.tfd);
        if (p[3].revents&POLLIN) krun_dns_udp_one(dns_bridge.fd2,dns_bridge.local2.sun_path);
        if (p[4].revents&POLLIN) krun_dns_tcp_accept(dns_bridge.tfd2);
    }
    return NULL;
}

int32_t krun_dns_start(const uint8_t *dir,int32_t port) {
    if (dns_bridge.running || !dir || strlen((const char*)dir)!=79 || port<=0 || port>65535) return -1;
    int lock=open((const char*)dir,O_RDONLY|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC);
    if (lock<0) return -1;
    if (!krun_private_dir(lock) || flock(lock,LOCK_EX|LOCK_NB)) { close(lock); return -1; }
    int fd=socket(AF_UNIX,SOCK_DGRAM,0);
    if (fd<0) { close(lock); return -1; }
    int tfd=socket(AF_UNIX,SOCK_STREAM,0);
    if (tfd<0) { close(fd); close(lock); return -1; }
    krun_set_nb_cloexec(fd);
    krun_set_nb_cloexec(tfd);
    dns_bridge.fd=fd;
    dns_bridge.tfd=tfd;
    dns_bridge.lock=lock;
    dns_bridge.fd2=-1; dns_bridge.tfd2=-1; dns_bridge.lock2=-1;
    dns_bridge.dir2[0]=0; dns_bridge.alias2[0]=0;
    krun_pod_addr(&dns_bridge.local,(const char*)dir,'u',53);
    krun_pod_addr(&dns_bridge.tcp_local,(const char*)dir,'t',53);
    dns_bridge.upstream.sin_family=AF_INET;
    dns_bridge.upstream.sin_addr.s_addr=htonl(INADDR_LOOPBACK);
    dns_bridge.upstream.sin_port=htons(port);
    unlinkat(lock,"u53",0);
    unlinkat(lock,"t53",0);
    if (bind(fd,(void*)&dns_bridge.local,sizeof(dns_bridge.local)) ||
        bind(tfd,(void*)&dns_bridge.tcp_local,sizeof(dns_bridge.tcp_local)) ||
        listen(tfd,16) || pipe(dns_bridge.stop)) goto fail;
    krun_set_nb_cloexec(dns_bridge.stop[0]);
    krun_set_nb_cloexec(dns_bridge.stop[1]);
    if (!strcmp((const char*)dir+39,"0a2b000200000000000000000000000000000000")) {
        memcpy(dns_bridge.dir2,dir,39);
        memcpy(dns_bridge.dir2+39,"0a2b000a00000000000000000000000000000000",41);
        memcpy(dns_bridge.alias2,dir,39);
        memcpy(dns_bridge.alias2+39,"0a2b000a",9);
        if (mkdir(dns_bridge.dir2,0700)==0) {
            int lock2=open(dns_bridge.dir2,O_RDONLY|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC);
            int fd2=socket(AF_UNIX,SOCK_DGRAM,0);
            int tfd2=socket(AF_UNIX,SOCK_STREAM,0);
            if (lock2>=0 && fd2>=0 && tfd2>=0) {
                krun_set_nb_cloexec(fd2); krun_set_nb_cloexec(tfd2);
                krun_pod_addr(&dns_bridge.local2,dns_bridge.dir2,'u',53);
                krun_pod_addr(&dns_bridge.tcp_local2,dns_bridge.dir2,'t',53);
                if (bind(fd2,(void*)&dns_bridge.local2,sizeof(dns_bridge.local2))==0 &&
                    bind(tfd2,(void*)&dns_bridge.tcp_local2,sizeof(dns_bridge.tcp_local2))==0 &&
                    listen(tfd2,16)==0 &&
                    symlink(dns_bridge.dir2+39,dns_bridge.alias2)==0) {
                    dns_bridge.fd2=fd2; dns_bridge.tfd2=tfd2; dns_bridge.lock2=lock2;
                } else {
                    unlinkat(lock2,"u53",0); unlinkat(lock2,"t53",0);
                    close(tfd2); close(fd2); close(lock2);
                    rmdir(dns_bridge.dir2); dns_bridge.dir2[0]=0; dns_bridge.alias2[0]=0;
                }
            } else {
                if (tfd2>=0) close(tfd2);
                if (fd2>=0) close(fd2);
                if (lock2>=0) close(lock2);
                rmdir(dns_bridge.dir2); dns_bridge.dir2[0]=0; dns_bridge.alias2[0]=0;
            }
        } else {
            dns_bridge.dir2[0]=0; dns_bridge.alias2[0]=0;
        }
    }
    if (!pthread_create(&dns_bridge.thread,NULL,krun_dns_loop,NULL)) { dns_bridge.running=1; return 0; }
    if (dns_bridge.fd2>=0) {
        unlinkat(dns_bridge.lock2,"u53",0); unlinkat(dns_bridge.lock2,"t53",0);
        close(dns_bridge.tfd2); close(dns_bridge.fd2); close(dns_bridge.lock2);
        unlink(dns_bridge.alias2); rmdir(dns_bridge.dir2);
        dns_bridge.fd2=-1; dns_bridge.tfd2=-1; dns_bridge.lock2=-1;
        dns_bridge.dir2[0]=0; dns_bridge.alias2[0]=0;
    }
    close(dns_bridge.stop[0]); close(dns_bridge.stop[1]);
fail:
    unlinkat(lock,"u53",0); unlinkat(lock,"t53",0);
    close(tfd); close(fd); close(lock); return -1;
}

int32_t krun_dns_stop(void) {
    if (!dns_bridge.running) return 0;
    dns_bridge.running=0;
    close(dns_bridge.stop[1]);
    pthread_join(dns_bridge.thread,NULL);
    close(dns_bridge.stop[0]); close(dns_bridge.fd); close(dns_bridge.tfd);
    unlinkat(dns_bridge.lock,"u53",0);
    unlinkat(dns_bridge.lock,"t53",0);
    close(dns_bridge.lock);
    if (dns_bridge.fd2>=0) {
        close(dns_bridge.fd2); close(dns_bridge.tfd2);
        unlinkat(dns_bridge.lock2,"u53",0); unlinkat(dns_bridge.lock2,"t53",0);
        close(dns_bridge.lock2);
        if (dns_bridge.alias2[0]) { unlink(dns_bridge.alias2); dns_bridge.alias2[0]=0; }
        if (dns_bridge.dir2[0]) { rmdir(dns_bridge.dir2); dns_bridge.dir2[0]=0; }
        dns_bridge.fd2=-1; dns_bridge.tfd2=-1; dns_bridge.lock2=-1;
    }
    return 0;
}

static struct {
    int running, tfd, lock, stop[2];
    struct sockaddr_in upstream;
    struct sockaddr_un tcp_local;
    pthread_t thread;
} api_bridge;

static void *krun_api_tcp_conn(void *arg) {
    int cfd = (int)(intptr_t)arg;
    int fl = fcntl(cfd, F_GETFL, 0);
    if (fl >= 0 && (fl & O_NONBLOCK)) fcntl(cfd, F_SETFL, fl & ~O_NONBLOCK);
    int ufd = socket(AF_INET, SOCK_STREAM, 0);
    if (ufd < 0) { close(cfd); return NULL; }
    fcntl(ufd, F_SETFD, FD_CLOEXEC);
#if defined(__APPLE__)
    int nosig = 1;
    setsockopt(cfd, SOL_SOCKET, SO_NOSIGPIPE, &nosig, sizeof(nosig));
    setsockopt(ufd, SOL_SOCKET, SO_NOSIGPIPE, &nosig, sizeof(nosig));
#endif
    if (connect(ufd, (struct sockaddr *)&api_bridge.upstream, sizeof(api_bridge.upstream)) != 0) {
        close(ufd); close(cfd); return NULL;
    }
    uint8_t buf[16384];
    int c_eof = 0, u_eof = 0;
    while (!c_eof || !u_eof) {
        struct pollfd pfds[2];
        int n = 0, ci = -1, ui = -1;
        if (!c_eof) { ci = n; pfds[n].fd = cfd; pfds[n].events = POLLIN; pfds[n].revents = 0; n++; }
        if (!u_eof) { ui = n; pfds[n].fd = ufd; pfds[n].events = POLLIN; pfds[n].revents = 0; n++; }
        if (n == 0) break;
        int rc = poll(pfds, (nfds_t)n, 60000);
        if (rc <= 0) break;
        if (ci >= 0 && (pfds[ci].revents & (POLLIN | POLLHUP | POLLERR))) {
            ssize_t r = read(cfd, buf, sizeof(buf));
            if (r <= 0) { c_eof = 1; shutdown(ufd, SHUT_WR); }
            else {
                ssize_t off = 0;
                while (off < r) {
                    ssize_t w = write(ufd, buf + off, (size_t)(r - off));
                    if (w <= 0) { c_eof = 1; u_eof = 1; break; }
                    off += w;
                }
            }
        }
        if (ui >= 0 && (pfds[ui].revents & (POLLIN | POLLHUP | POLLERR))) {
            ssize_t r = read(ufd, buf, sizeof(buf));
            if (r <= 0) { u_eof = 1; shutdown(cfd, SHUT_WR); }
            else {
                ssize_t off = 0;
                while (off < r) {
                    ssize_t w = write(cfd, buf + off, (size_t)(r - off));
                    if (w <= 0) { c_eof = 1; u_eof = 1; break; }
                    off += w;
                }
            }
        }
    }
    close(ufd);
    close(cfd);
    return NULL;
}

static void *krun_api_loop(void *unused) {
    (void)unused;
    struct pollfd p[2] = { {api_bridge.stop[0],POLLIN,0}, {api_bridge.tfd,POLLIN,0} };
    for (;;) {
        p[0].revents=0; p[1].revents=0;
        if (poll(p,2,-1)<0) { if (errno==EINTR) continue; break; }
        if (p[0].revents) break;
        if (p[1].revents&POLLIN) {
            for (;;) {
                int cfd=accept(api_bridge.tfd,NULL,NULL);
                if (cfd<0) break;
                fcntl(cfd,F_SETFD,FD_CLOEXEC);
                pthread_t thr;
                pthread_attr_t attr;
                pthread_attr_init(&attr);
                pthread_attr_setdetachstate(&attr,PTHREAD_CREATE_DETACHED);
                if (pthread_create(&thr,&attr,krun_api_tcp_conn,(void*)(intptr_t)cfd)!=0) close(cfd);
                pthread_attr_destroy(&attr);
            }
        }
    }
    return NULL;
}

int32_t krun_api_start(const uint8_t *dir,int32_t port) {
    if (api_bridge.running || !dir || strlen((const char*)dir)!=79 || port<=0 || port>65535) return -1;
    int lock=open((const char*)dir,O_RDONLY|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC);
    if (lock<0) return -1;
    if (!krun_private_dir(lock) || flock(lock,LOCK_EX|LOCK_NB)) { close(lock); return -1; }
    int tfd=socket(AF_UNIX,SOCK_STREAM,0);
    if (tfd<0) { close(lock); return -1; }
    krun_set_nb_cloexec(tfd);
    api_bridge.tfd=tfd; api_bridge.lock=lock;
    krun_pod_addr(&api_bridge.tcp_local,(const char*)dir,'t',443);
    api_bridge.upstream.sin_family=AF_INET;
    api_bridge.upstream.sin_addr.s_addr=htonl(INADDR_LOOPBACK);
    api_bridge.upstream.sin_port=htons(port);
    unlinkat(lock,"t443",0);
    if (bind(tfd,(void*)&api_bridge.tcp_local,sizeof(api_bridge.tcp_local)) ||
        listen(tfd,32) || pipe(api_bridge.stop)) goto fail;
    krun_set_nb_cloexec(api_bridge.stop[0]);
    krun_set_nb_cloexec(api_bridge.stop[1]);
    if (!pthread_create(&api_bridge.thread,NULL,krun_api_loop,NULL)) { api_bridge.running=1; return 0; }
    close(api_bridge.stop[0]); close(api_bridge.stop[1]);
fail:
    unlinkat(lock,"t443",0);
    close(tfd); close(lock); return -1;
}

int32_t krun_api_stop(void) {
    if (!api_bridge.running) return 0;
    api_bridge.running=0;
    close(api_bridge.stop[1]);
    pthread_join(api_bridge.thread,NULL);
    close(api_bridge.stop[0]); close(api_bridge.tfd);
    unlinkat(api_bridge.lock,"t443",0);
    close(api_bridge.lock);
    return 0;
}

#define KRUN_MAX_VIP_BRIDGES 64
typedef struct {
    int used;
    int tfd;
    int lock;
    int stop[2];
    int vport;
    char sock_name[16];
    struct sockaddr_un tcp_local;
    struct sockaddr_in upstream;
    pthread_t thread;
} KrunVipBridge;
static KrunVipBridge g_vip_bridges[KRUN_MAX_VIP_BRIDGES];
static pthread_mutex_t g_vip_mu = PTHREAD_MUTEX_INITIALIZER;

typedef struct {
    int cfd;
    struct sockaddr_in upstream;
} KrunVipConnArg;

static void *krun_vip_conn_thread(void *arg) {
    KrunVipConnArg *ca = (KrunVipConnArg *)arg;
    int cfd = ca->cfd;
    struct sockaddr_in dst = ca->upstream;
    free(ca);
    int ufd = socket(AF_INET, SOCK_STREAM, 0);
    if (ufd < 0) { close(cfd); return NULL; }
    fcntl(ufd, F_SETFD, FD_CLOEXEC);
    struct timeval tv = {5, 0};
    setsockopt(ufd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    setsockopt(ufd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
    if (connect(ufd, (struct sockaddr *)&dst, sizeof(dst)) != 0) {
        close(ufd); close(cfd); return NULL;
    }
    uint8_t buf[16384];
    int c_eof = 0, u_eof = 0;
    while (!c_eof || !u_eof) {
        struct pollfd pfds[2];
        int n = 0, ci = -1, ui = -1;
        if (!c_eof) { ci = n; pfds[n].fd = cfd; pfds[n].events = POLLIN; pfds[n].revents = 0; n++; }
        if (!u_eof) { ui = n; pfds[n].fd = ufd; pfds[n].events = POLLIN; pfds[n].revents = 0; n++; }
        if (n == 0) break;
        int rc = poll(pfds, (nfds_t)n, 60000);
        if (rc <= 0) break;
        if (ci >= 0 && (pfds[ci].revents & (POLLIN | POLLHUP | POLLERR))) {
            ssize_t r = read(cfd, buf, sizeof(buf));
            if (r <= 0) { c_eof = 1; shutdown(ufd, SHUT_WR); }
            else {
                ssize_t off = 0;
                while (off < r) {
                    ssize_t w = write(ufd, buf + off, (size_t)(r - off));
                    if (w <= 0) { c_eof = 1; u_eof = 1; break; }
                    off += w;
                }
            }
        }
        if (ui >= 0 && (pfds[ui].revents & (POLLIN | POLLHUP | POLLERR))) {
            ssize_t r = read(ufd, buf, sizeof(buf));
            if (r <= 0) { u_eof = 1; shutdown(cfd, SHUT_WR); }
            else {
                ssize_t off = 0;
                while (off < r) {
                    ssize_t w = write(cfd, buf + off, (size_t)(r - off));
                    if (w <= 0) { c_eof = 1; u_eof = 1; break; }
                    off += w;
                }
            }
        }
    }
    close(ufd); close(cfd);
    return NULL;
}

static void *krun_vip_loop(void *arg) {
    KrunVipBridge *b = (KrunVipBridge *)arg;
    struct pollfd p[2] = { {b->stop[0], POLLIN, 0}, {b->tfd, POLLIN, 0} };
    for (;;) {
        p[0].revents = 0; p[1].revents = 0;
        if (poll(p, 2, -1) < 0) { if (errno == EINTR) continue; break; }
        if (p[0].revents) break;
        if (p[1].revents & POLLIN) {
            for (;;) {
                int cfd = accept(b->tfd, NULL, NULL);
                if (cfd < 0) break;
                fcntl(cfd, F_SETFD, FD_CLOEXEC);
                KrunVipConnArg *ca = (KrunVipConnArg *)malloc(sizeof(KrunVipConnArg));
                if (!ca) { close(cfd); continue; }
                ca->cfd = cfd;
                ca->upstream = b->upstream;
                pthread_t thr;
                pthread_attr_t attr;
                pthread_attr_init(&attr);
                pthread_attr_setdetachstate(&attr, PTHREAD_CREATE_DETACHED);
                if (pthread_create(&thr, &attr, krun_vip_conn_thread, ca) != 0) { free(ca); close(cfd); }
                pthread_attr_destroy(&attr);
            }
        }
    }
    return NULL;
}

int64_t krun_vip_bridge_start(const uint8_t *dir, int32_t vport, const uint8_t *host_ip, int32_t host_port) {
    if (!dir || !host_ip || strlen((const char *)dir) != 79 || vport <= 0 || vport > 65535 || host_port <= 0 || host_port > 65535) return -1;
    struct in_addr ina;
    if (inet_pton(AF_INET, (const char *)host_ip, &ina) != 1) return -1;
    pthread_mutex_lock(&g_vip_mu);
    int slot = -1;
    for (int i = 0; i < KRUN_MAX_VIP_BRIDGES; i++) {
        if (!g_vip_bridges[i].used) { slot = i; break; }
    }
    if (slot < 0) { pthread_mutex_unlock(&g_vip_mu); return -1; }
    KrunVipBridge *b = &g_vip_bridges[slot];
    memset(b, 0, sizeof(*b));
    int lock = open((const char *)dir, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (lock < 0) { pthread_mutex_unlock(&g_vip_mu); return -1; }
    if (!krun_private_dir(lock)) { close(lock); pthread_mutex_unlock(&g_vip_mu); return -1; }
    int tfd = socket(AF_UNIX, SOCK_STREAM, 0);
    if (tfd < 0) { close(lock); pthread_mutex_unlock(&g_vip_mu); return -1; }
    krun_set_nb_cloexec(tfd);
    b->tfd = tfd; b->lock = lock; b->vport = vport;
    snprintf(b->sock_name, sizeof(b->sock_name), "t%d", vport);
    krun_pod_addr(&b->tcp_local, (const char *)dir, 't', vport);
    b->upstream.sin_family = AF_INET;
    b->upstream.sin_addr = ina;
    b->upstream.sin_port = htons((uint16_t)host_port);
    unlinkat(lock, b->sock_name, 0);
    if (bind(tfd, (void *)&b->tcp_local, sizeof(b->tcp_local)) || listen(tfd, 32) || pipe(b->stop)) {
        unlinkat(lock, b->sock_name, 0); close(tfd); close(lock);
        pthread_mutex_unlock(&g_vip_mu); return -1;
    }
    krun_set_nb_cloexec(b->stop[0]); krun_set_nb_cloexec(b->stop[1]);
    if (pthread_create(&b->thread, NULL, krun_vip_loop, b) != 0) {
        close(b->stop[0]); close(b->stop[1]); unlinkat(lock, b->sock_name, 0); close(tfd); close(lock);
        pthread_mutex_unlock(&g_vip_mu); return -1;
    }
    b->used = 1;
    pthread_mutex_unlock(&g_vip_mu);
    return (int64_t)(slot + 1);
}

int32_t krun_vip_bridge_stop(int64_t handle) {
    if (handle <= 0 || handle > KRUN_MAX_VIP_BRIDGES) return -1;
    pthread_mutex_lock(&g_vip_mu);
    KrunVipBridge *b = &g_vip_bridges[handle - 1];
    if (!b->used) { pthread_mutex_unlock(&g_vip_mu); return 0; }
    uint8_t x = 1; ssize_t _w = write(b->stop[1], &x, 1); (void)_w;
    pthread_t thr = b->thread;
    pthread_mutex_unlock(&g_vip_mu);
    pthread_join(thr, NULL);
    pthread_mutex_lock(&g_vip_mu);
    close(b->stop[0]); close(b->stop[1]); close(b->tfd);
    unlinkat(b->lock, b->sock_name, 0);
    close(b->lock);
    memset(b, 0, sizeof(*b));
    pthread_mutex_unlock(&g_vip_mu);
    return 0;
}

int32_t krun_udp_proxy_stop(int64_t handle) {
    if (handle <= 0 || handle > KRUN_MAX_UDP_PROXIES) return -1;
    pthread_mutex_lock(&g_udp_proxy_mu);
    KrunUdpProxySlot *s = &g_udp_proxies[handle - 1];
    if (!s->used) { pthread_mutex_unlock(&g_udp_proxy_mu); return 0; }
    uint8_t b = 1;
    ssize_t _w = write(s->stop_pipe[1], &b, 1); (void)_w;
    pthread_t thr = s->thr;
    pthread_mutex_unlock(&g_udp_proxy_mu);
    pthread_join(thr, NULL);
    pthread_mutex_lock(&g_udp_proxy_mu);
    if (s->ufd >= 0) close(s->ufd);
    if (s->stop_pipe[0] >= 0) close(s->stop_pipe[0]);
    if (s->stop_pipe[1] >= 0) close(s->stop_pipe[1]);
    memset(s, 0, sizeof(*s));
    pthread_mutex_unlock(&g_udp_proxy_mu);
    return 0;
}

/* Zero-copy CoW file snapshot primitive: APFS clonefile (macOS), FICLONE / copy_file_range (Linux), fallback read/write. */
int32_t krun_copy_file_cow(const uint8_t *src, const uint8_t *dst, uint32_t mode) {
    if (!src || !dst) return -1;
#if defined(__APPLE__)
    unlink((const char *)dst);
    if (clonefile((const char *)src, (const char *)dst, 0) == 0) {
        (void)chmod((const char *)dst, (mode_t)(mode & 0777));
        return 0;
    }
#endif
    int sfd = open((const char *)src, O_RDONLY | O_CLOEXEC);
    if (sfd < 0) return -1;
    int dfd = open((const char *)dst, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, (mode_t)(mode & 0777));
    if (dfd < 0) { close(sfd); return -1; }
    int ok = 0;
#if defined(__linux__)
    if (ioctl(dfd, _IOW(0x94, 9, int), sfd) == 0) {
        ok = 1;
    } else {
        struct stat st;
        if (fstat(sfd, &st) == 0 && st.st_size > 0) {
            loff_t rem = (loff_t)st.st_size;
            ok = 1;
            while (rem > 0) {
                ssize_t n = copy_file_range(sfd, NULL, dfd, NULL, (size_t)rem, 0);
                if (n < 0) {
                    if (errno == EINTR) continue;
                    ok = 0;
                    lseek(sfd, 0, SEEK_SET);
                    lseek(dfd, 0, SEEK_SET);
                    break;
                }
                if (n == 0) break;
                rem -= n;
            }
        } else if (fstat(sfd, &st) == 0 && st.st_size == 0) {
            ok = 1;
        }
    }
#endif
    if (!ok) {
        uint8_t buf[65536];
        ok = 1;
        for (;;) {
            ssize_t r = read(sfd, buf, sizeof(buf));
            if (r < 0) { if (errno == EINTR) continue; ok = 0; break; }
            if (r == 0) break;
            ssize_t off = 0;
            while (off < r) {
                ssize_t w = write(dfd, buf + off, (size_t)(r - off));
                if (w <= 0) { if (w < 0 && errno == EINTR) continue; ok = 0; break; }
                off += w;
            }
            if (!ok) break;
        }
    }
    (void)fchmod(dfd, (mode_t)(mode & 0777));
    close(sfd);
    close(dfd);
    return ok ? 0 : -1;
}

/* Event-driven supervisor wake self-pipe (SIGCHLD + SIGUSR1 -> zero sleep_ms(5) polling). */
static int g_sup_wake[2] = {-1, -1};
static void krun_sup_wake_handler(int sig) {
    (void)sig;
    int saved = errno;
    if (g_sup_wake[1] >= 0) {
        uint8_t b = 1;
        ssize_t _w = write(g_sup_wake[1], &b, 1); (void)_w;
    }
    errno = saved;
}
int32_t krun_sup_wake_init(void) {
    // The supervisor must survive gateway group shutdown to reap the job.
    // Block TERM across fork so an early stop stays pending until the job
    // has replaced the inherited gateway handler, even before exec.
    sigset_t term;
    sigemptyset(&term);
    sigaddset(&term, SIGTERM);
    if (sigprocmask(SIG_BLOCK, &term, NULL) != 0) return -1;
    g_supervisor = 1;
    if (g_sup_wake[0] >= 0) { close(g_sup_wake[0]); g_sup_wake[0] = -1; }
    if (g_sup_wake[1] >= 0) { close(g_sup_wake[1]); g_sup_wake[1] = -1; }
    if (pipe(g_sup_wake) != 0) return -1;
    krun_set_nb_cloexec(g_sup_wake[0]);
    krun_set_nb_cloexec(g_sup_wake[1]);
    struct sigaction sa;
    memset(&sa, 0, sizeof(sa));
    sa.sa_handler = krun_sup_wake_handler;
    sa.sa_flags = SA_RESTART;
    sigaction(SIGCHLD, &sa, NULL);
    sigaction(SIGUSR1, &sa, NULL);
    return 0;
}
int32_t krun_proc_wait_io(int64_t id, int32_t timeout_ms) {
    struct pollfd pfds[3];
    nfds_t nfds = 0;
    if (id > 0 && id <= KRUN_MAX_SLOTS && g_slots[id - 1].used && !g_slots[id - 1].done) {
        if (g_slots[id - 1].out_fd >= 0) { pfds[nfds].fd = g_slots[id - 1].out_fd; pfds[nfds].events = POLLIN; pfds[nfds].revents = 0; nfds++; }
        if (g_slots[id - 1].err_fd >= 0) { pfds[nfds].fd = g_slots[id - 1].err_fd; pfds[nfds].events = POLLIN; pfds[nfds].revents = 0; nfds++; }
    }
    int wake_idx = -1;
    if (g_sup_wake[0] >= 0) {
        wake_idx = (int)nfds;
        pfds[nfds].fd = g_sup_wake[0]; pfds[nfds].events = POLLIN; pfds[nfds].revents = 0; nfds++;
    }
    if (nfds == 0) return 0;
    int r = poll(pfds, nfds, timeout_ms);
    if (wake_idx >= 0 && r > 0 && (pfds[wake_idx].revents & POLLIN)) {
        uint8_t drain[64];
        while (read(g_sup_wake[0], drain, sizeof(drain)) > 0) {}
    }
    return (r > 0) ? 1 : 0;
}

/* Spawn persistent warm `knix worker` over bidirectional pipes and verify "KNIXW1\n" handshake. */
int32_t krun_worker_spawn(const uint8_t *knix_bin, int32_t *in_w_out, int32_t *out_r_out, int32_t *pid_out) {
    if (!knix_bin || !in_w_out || !out_r_out || !pid_out) return -1;
    *in_w_out = -1; *out_r_out = -1; *pid_out = -1;
    int p_in[2] = {-1, -1}, p_out[2] = {-1, -1};
    if (pipe(p_in) != 0 || pipe(p_out) != 0) {
        if (p_in[0] >= 0) { close(p_in[0]); close(p_in[1]); }
        if (p_out[0] >= 0) { close(p_out[0]); close(p_out[1]); }
        return -1;
    }
    pid_t parent_pid = getpid();
    pid_t pid = fork();
    if (pid < 0) {
        close(p_in[0]); close(p_in[1]); close(p_out[0]); close(p_out[1]);
        return -1;
    }
    if (pid == 0) {
        setpgid(0, 0);
        krun_reset_child_lifecycle(parent_pid);
        dup2(p_in[0], 0);
        dup2(p_out[1], 1);
        int dn = open("/dev/null", O_WRONLY);
        if (dn >= 0) { dup2(dn, 2); close(dn); }
        close(p_in[0]); close(p_in[1]);
        close(p_out[0]); close(p_out[1]);
        char *argv[3] = { (char *)knix_bin, (char *)"worker", NULL };
        execvp(argv[0], argv);
        _exit(127);
    }
    setpgid(pid, pid);
    krun_reaper_send(1, (int32_t)pid);
    close(p_in[0]);
    close(p_out[1]);
    fcntl(p_in[1], F_SETFD, FD_CLOEXEC);
    fcntl(p_out[0], F_SETFD, FD_CLOEXEC);
    struct pollfd pfd = { p_out[0], POLLIN, 0 };
    uint8_t banner[7] = {0};
    int got = 0;
    while (got < 7) {
        int pr = poll(&pfd, 1, 2000);
        if (pr < 0 && errno == EINTR) continue;
        if (pr <= 0) { got = -1; break; }
        ssize_t n = read(p_out[0], banner + got, (size_t)(7 - got));
        if (n <= 0) { if (n < 0 && errno == EINTR) continue; got = -1; break; }
        got += (int)n;
    }
    if (got != 7 || memcmp(banner, "KNIXW1\n", 7) != 0) {
        close(p_in[1]); close(p_out[0]);
        kill(-pid, SIGKILL); kill(pid, SIGKILL);
        krun_reaper_send(2, (int32_t)pid);
        int wst = 0; while (waitpid(pid, &wst, 0) < 0 && errno == EINTR) {}
        return -1;
    }
    *in_w_out = p_in[1];
    *out_r_out = p_out[0];
    *pid_out = (int32_t)pid;
    return 0;
}

void krun_worker_close(int32_t pid, int32_t in_w, int32_t out_r) {
    if (in_w >= 0) close(in_w);
    if (out_r >= 0) close(out_r);
    if (pid > 0) {
        kill(-pid, SIGKILL);
        kill(pid, SIGKILL);
        krun_reaper_send(2, pid);
        int wst = 0;
        while (waitpid(pid, &wst, 0) < 0 && errno == EINTR) {}
    }
}

""");
}

fn emit_win_shim() {
    write_stdout("""
#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <io.h>
#include <fcntl.h>
#include <winsock2.h>
#include <ws2tcpip.h>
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

int64_t krun_posix_read(int32_t fd, uint8_t *buf, uint64_t count) {
    if (fd == 0) ensure_binary_stdio();
    unsigned int n = count > 0x7fffffffULL ? 0x7fffffffU : (unsigned int)count;
    return (int64_t)_read(fd, buf, n);
}

int64_t krun_posix_write(int32_t fd, const uint8_t *buf, uint64_t count) {
    if (fd == 1) ensure_binary_stdio();
    unsigned int n = count > 0x7fffffffULL ? 0x7fffffffU : (unsigned int)count;
    return (int64_t)_write(fd, buf, n);
}

int32_t krun_posix_close(int32_t fd) { return _close(fd); }
int32_t krun_posix_unlink(const uint8_t *path) {
    wchar_t wp[1024];
    if (krun_utf8_to_wide_path(path, wp, 1024) <= 0) return -1;
    return DeleteFileW(wp) ? 0 : -1;
}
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
int32_t krun_cri_lock(const uint8_t *path) { (void)path; return -1; }
int32_t krun_cri_prepare_socket(const uint8_t *path) { (void)path; return -1; }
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

int32_t krun_posix_socket(int32_t d, int32_t t, int32_t p) { (void)d; (void)t; (void)p; return -1; }
int32_t krun_posix_bind(int32_t f, const uint8_t *a, uint32_t l) { (void)f; (void)a; (void)l; return -1; }
int32_t krun_posix_listen(int32_t f, int32_t b) { (void)f; (void)b; return -1; }
int32_t krun_posix_accept(int32_t f, uint64_t a, uint64_t l) { (void)f; (void)a; (void)l; return -1; }
int32_t krun_posix_connect(int32_t f, const uint8_t *a, uint32_t l) { (void)f; (void)a; (void)l; return -1; }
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
        WriteFile(s->h_in_w, &ctrlc, 1, &wr, NULL);
        return 0;
    }
    if (s->h_job) TerminateJobObject(s->h_job, 137);
    if (s->h_proc) TerminateProcess(s->h_proc, 137);
    return 0;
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
static int g_win_watch_fds[4] = { -1, -1, -1, -1 };
typedef struct {
    int used;
    HANDLE h_proc;
    HANDLE h_job;
} KrunWinWorker;
#define KRUN_WIN_MAX_WORKERS 8
static KrunWinWorker g_win_workers[KRUN_WIN_MAX_WORKERS];

void krun_broker_watch_fd(int32_t slot, int32_t fd) {
    if (slot >= 0 && slot < 4) g_win_watch_fds[slot] = fd;
}
static int win_watch_ready(void) {
    for (int w = 0; w < 4; w++) {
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
    if (win_watch_ready()) return 2;
    int has_watch = 0;
    for (int w = 0; w < 4; w++) { if (g_win_watch_fds[w] >= 0) { has_watch = 1; break; } }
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
int32_t krun_worker_spawn(const uint8_t *knix_bin, int32_t *in_w_out, int32_t *out_r_out, int32_t *pid_out) {
    if (!knix_bin || !in_w_out || !out_r_out || !pid_out) return -1;
    *in_w_out = -1; *out_r_out = -1; *pid_out = -1;
    ensure_binary_stdio();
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
        if (h_job) { TerminateJobObject(h_job, 137); CloseHandle(h_job); }
        TerminateProcess(pi.hProcess, 137);
        WaitForSingleObject(pi.hProcess, 1000);
        CloseHandle(pi.hProcess);
        return -1;
    }
    int fd_in = _open_osfhandle((intptr_t)in_w, _O_WRONLY | _O_BINARY);
    int fd_out = _open_osfhandle((intptr_t)out_r, _O_RDONLY | _O_BINARY);
    if (fd_in < 0 || fd_out < 0) {
        if (fd_in >= 0) _close(fd_in); else CloseHandle(in_w);
        if (fd_out >= 0) _close(fd_out); else CloseHandle(out_r);
        if (h_job) { TerminateJobObject(h_job, 137); CloseHandle(h_job); }
        CloseHandle(pi.hProcess);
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
void krun_worker_close(int32_t pid, int32_t in_w, int32_t out_r) {
    if (in_w >= 0) _close(in_w);
    if (pid > 0 && pid <= KRUN_WIN_MAX_WORKERS) {
        KrunWinWorker *w = &g_win_workers[pid - 1];
        if (w->used) {
            if (w->h_proc) {
                if (WaitForSingleObject(w->h_proc, 1500) != WAIT_OBJECT_0) {
                    if (w->h_job) TerminateJobObject(w->h_job, 137);
                    TerminateProcess(w->h_proc, 137);
                    WaitForSingleObject(w->h_proc, 500);
                }
                CloseHandle(w->h_proc);
            }
            if (w->h_job) CloseHandle(w->h_job);
            w->h_proc = NULL; w->h_job = NULL; w->used = 0;
        }
    }
    if (out_r >= 0) _close(out_r);
}
int32_t krun_socket_set_timeouts(int32_t fd, int32_t r, int32_t s) { (void)fd;(void)r;(void)s; return 0; }
int32_t krun_pod_dir(const uint8_t *p,int32_t action) { (void)p;(void)action;return -38; }
int64_t krun_tcp_proxy_start(const uint8_t *a, int32_t b, const uint8_t *c, int32_t d) { (void)a;(void)b;(void)c;(void)d; return -38; }
int32_t krun_tcp_proxy_stop(int64_t h) { (void)h; return 0; }
int64_t krun_udp_proxy_start(const uint8_t *a, int32_t b, const uint8_t *c, int32_t d) { (void)a;(void)b;(void)c;(void)d; return -38; }
int32_t krun_dns_start(const uint8_t *d,int32_t p) { (void)d;(void)p;return -38; }
int32_t krun_dns_stop(void) { return -38; }
int32_t krun_api_start(const uint8_t *d,int32_t p) { (void)d;(void)p;return -38; }
int32_t krun_api_stop(void) { return -38; }
int64_t krun_vip_bridge_start(const uint8_t *d,int32_t vp,const uint8_t *hi,int32_t hp) { (void)d;(void)vp;(void)hi;(void)hp;return -38; }
int32_t krun_vip_bridge_stop(int64_t h) { (void)h;return 0; }
int32_t krun_udp_proxy_stop(int64_t h) { (void)h; return 0; }
int32_t krun_getuid(void) { return 0; }
void krun_fast_exit(int32_t code) { _exit(code); }
int32_t krun_unix_peer_cred(int32_t fd, int32_t *u, int32_t *g, int32_t *p) { (void)fd; if(u)*u=-1; if(g)*g=-1; if(p)*p=-1; return -38; }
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
int32_t krun_tcp_listen(const uint8_t *a, int32_t b, int32_t *c) { (void)a;(void)b; if(c)*c=0; return -38; }
int32_t krun_tcp_connect(const uint8_t *a, int32_t b) { (void)a;(void)b; return -38; }
int32_t krun_async_fork_pipe(int32_t k, int32_t *a, int32_t *b) { (void)k; if(a)*a=-1; if(b)*b=-1; return -38; }
int32_t krun_waitpid_nonblock(int32_t a, int32_t *b) { (void)a; if(b)*b=0; return -38; }
""");
}

fn main() {
    let argv = args();
    var hos: u8[>..] = [];
    if argv.len >= 2 {
        hos.append(argv[1]);
    } else {
        let _ = host_os(hos);
    }
    if hos[..] == "windows" {
        emit_win_shim();
    } else {
        emit_unix_shim();
    }
}
