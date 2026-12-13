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
int32_t krun_posix_socket(int32_t d, int32_t t, int32_t p) { return socket(d, t, p); }
int32_t krun_posix_bind(int32_t f, const uint8_t *a, uint32_t l) { return bind(f, (const struct sockaddr *)a, (socklen_t)l); }
int32_t krun_posix_listen(int32_t f, int32_t b) { return listen(f, b); }
int32_t krun_posix_accept(int32_t f, uint64_t a, uint64_t l) { return accept(f, (struct sockaddr *)(uintptr_t)a, (socklen_t *)(uintptr_t)l); }
int32_t krun_posix_connect(int32_t f, const uint8_t *a, uint32_t l) { return connect(f, (const struct sockaddr *)a, (socklen_t)l); }
int32_t krun_posix_kill(int32_t p, int32_t s) { return kill((pid_t)p, s); }
int32_t krun_posix_unlink(const uint8_t *p) { return unlink((const char *)p); }
int32_t krun_posix_rename(const uint8_t *o, const uint8_t *n) { return rename((const char *)o, (const char *)n); }
int32_t krun_posix_fork(void) { return (int32_t)fork(); }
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
        if (sbrc != 0) _exit(126); /* fail-closed */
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
        setpgid(0, 0);
        if (in_fd >= 0) { dup2(in_fd, 0); close(in_fd); }
        dup2(out_p[1], 1);
        dup2(err_p[1], 2);
        close(out_p[0]); close(out_p[1]);
        close(err_p[0]); close(err_p[1]);
        if (has_cwd) { if (chdir(cwd_c) != 0) _exit(126); }
        krun_apply_unix_sandbox(mem_max, pids_max, fsize_max, net_mode, block_private, has_cwd ? cwd_c : NULL, rw_nul, rw_len);
        if (envp) {
            extern char **environ;
            environ = envp;
        }
        execvp(argv[0], argv);
        _exit(127);
    }

    setpgid(pid, pid);
    close(out_p[1]);
    close(err_p[1]);
    if (in_fd >= 0) close(in_fd);
    krun_set_nb_cloexec(out_p[0]);
    krun_set_nb_cloexec(err_p[0]);
    krun_free_vec(argv);
    krun_free_vec(envp);

    KrunProcSlot *s = &g_slots[slot_id - 1];
    s->is_pty = 0;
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
    pid_t pid = fork();
    if (pid < 0) {
        close(in_p[0]); close(in_p[1]); close(out_p[0]); close(out_p[1]); close(err_p[0]); close(err_p[1]);
        g_slots[slot_id - 1].used = 0;
        krun_free_vec(argv); krun_free_vec(envp);
        return -1;
    }
    if (pid == 0) {
        setpgid(0, 0);
        dup2(in_p[0], 0); dup2(out_p[1], 1); dup2(err_p[1], 2);
        close(in_p[0]); close(in_p[1]); close(out_p[0]); close(out_p[1]); close(err_p[0]); close(err_p[1]);
        if (has_cwd) { if (chdir(cwd_c) != 0) _exit(126); }
        krun_apply_unix_sandbox(0, 0, 0, net_mode, block_private, has_cwd ? cwd_c : NULL, rw_nul, rw_len);
        if (envp) { extern char **environ; environ = envp; }
        execvp(argv[0], argv);
        _exit(127);
    }
    setpgid(pid, pid);
    close(in_p[0]); close(out_p[1]); close(err_p[1]);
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
    while (off < len) {
        ssize_t n = write(s->master_fd, buf + off, (size_t)(len - off));
        if (n < 0) {
            if (errno == EAGAIN || errno == EWOULDBLOCK) { usleep(1000); continue; }
            return -1;
        }
        if (n == 0) break;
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
    return 0;
}

int64_t krun_proc_read_err(int64_t id, uint8_t *buf, int64_t cap) {
    if (id <= 0 || id > KRUN_MAX_SLOTS || cap <= 0) return 0;
    KrunProcSlot *s = &g_slots[id - 1];
    if (!s->used || s->is_pty || s->err_fd < 0) return 0;
    ssize_t n = read(s->err_fd, buf, (size_t)cap);
    if (n > 0) return (int64_t)n;
    return 0;
}

int32_t krun_proc_signal(int64_t id, int32_t sig) {
    if (id <= 0 || id > KRUN_MAX_SLOTS) return -1;
    KrunProcSlot *s = &g_slots[id - 1];
    if (!s->used || s->pid <= 0) return -1;
    int r = kill(-s->pid, sig);
    if (r != 0) r = kill(s->pid, sig);
    return r;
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
    pid_t r = wait4(s->pid, &st, WNOHANG, &ru);
    if (r == s->pid) {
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
    struct proc_taskinfo pti;
    if (proc_pidinfo(s->pid, PROC_PIDTASKINFO, 0, &pti, sizeof(pti)) == (int)sizeof(pti)) {
        return (int64_t)pti.pti_resident_size;
    }
    return 0;
#elif defined(__linux__)
    char path[64];
    snprintf(path, sizeof(path), "/proc/%d/statm", (int)s->pid);
    FILE *f = fopen(path, "r");
    if (!f) return 0;
    long sz = 0, res = 0;
    if (fscanf(f, "%ld %ld", &sz, &res) != 2) res = 0;
    fclose(f);
    return (int64_t)res * (int64_t)sysconf(_SC_PAGESIZE);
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
        int st = 0;
        waitpid(s->pid, &st, 0);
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
    int s = socket(AF_INET, SOCK_STREAM, 0);
    if (s < 0) return 1;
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
        if (pr < 0) break;
        if (pr == 0) continue;
        int idx = 0;
        if (!stdin_eof) {
            if (pfds[idx].revents & (POLLIN | POLLHUP)) {
                ssize_t r = read(0, buf, sizeof(buf));
                if (r <= 0) { stdin_eof = 1; shutdown(s, SHUT_WR); }
                else {
                    ssize_t off = 0;
                    while (off < r) {
                        ssize_t w = write(s, buf + off, (size_t)(r - off));
                        if (w <= 0) goto done;
                        off += w;
                    }
                }
            }
            idx++;
        }
        if (pfds[idx].revents & (POLLIN | POLLHUP | POLLERR)) {
            ssize_t r = read(s, buf, sizeof(buf));
            if (r <= 0) break;
            ssize_t off = 0;
            while (off < r) {
                ssize_t w = write(1, buf + off, (size_t)(r - off));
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
    return (int64_t)open((const char *)path, O_CREAT | O_WRONLY | O_TRUNC, 0644);
}
int64_t krun_sparse_write(int64_t fd, const uint8_t *buf, int64_t len) {
    int64_t off = 0;
    while (off < len) {
        ssize_t w = write((int)fd, buf + off, (size_t)(len - off));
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
    int fd = open((const char *)path, O_RDONLY);
    if (fd < 0) return -1;
    CC_SHA256_CTX ctx;
    CC_SHA256_Init(&ctx);
    uint8_t *buf = (uint8_t *)malloc(262144);
    if (!buf) { close(fd); return -1; }
    for (;;) {
        ssize_t n = read(fd, buf, 262144);
        if (n < 0) { free(buf); close(fd); return -1; }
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
    int fd = open((const char *)path, O_RDONLY);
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
                if (n < 0) { ok = 0; break; }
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
        if (n < 0) { free(buf); close(fd); return -1; }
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

typedef struct {
    int cfd;
    char target_ip[64];
    int target_port;
} KrunTcpConnArg;

static void *krun_tcp_conn_thread(void *arg) {
    KrunTcpConnArg *ca = (KrunTcpConnArg *)arg;
    int cfd = ca->cfd;
    int tfd = socket(AF_INET, SOCK_STREAM, 0);
    if (tfd < 0) { close(cfd); free(ca); return NULL; }
    struct sockaddr_in dst;
    memset(&dst, 0, sizeof(dst));
    dst.sin_family = AF_INET;
    dst.sin_port = htons((uint16_t)ca->target_port);
    if (inet_pton(AF_INET, ca->target_ip, &dst.sin_addr) != 1 ||
        connect(tfd, (struct sockaddr *)&dst, sizeof(dst)) != 0) {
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
            ssize_t r = read(cfd, buf, sizeof(buf));
            if (r <= 0) { c_eof = 1; shutdown(tfd, SHUT_WR); }
            else {
                ssize_t off = 0;
                while (off < r) {
                    ssize_t w = write(tfd, buf + off, (size_t)(r - off));
                    if (w <= 0) { c_eof = 1; t_eof = 1; break; }
                    off += w;
                }
            }
        }
        if (ti >= 0 && (pfds[ti].revents & (POLLIN | POLLHUP | POLLERR))) {
            ssize_t r = read(tfd, buf, sizeof(buf));
            if (r <= 0) { t_eof = 1; shutdown(cfd, SHUT_WR); }
            else {
                ssize_t off = 0;
                while (off < r) {
                    ssize_t w = write(cfd, buf + off, (size_t)(r - off));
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
    char target_ip[64];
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
                KrunTcpConnArg *ca = (KrunTcpConnArg *)calloc(1, sizeof(KrunTcpConnArg));
                if (ca) {
                    ca->cfd = cfd;
                    snprintf(ca->target_ip, sizeof(ca->target_ip), "%s", slot->target_ip);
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
                             const uint8_t *target_ip, int32_t target_port) {
    if (!target_ip || host_port <= 0 || host_port > 65535 || target_port <= 0 || target_port > 65535) return -EINVAL;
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
    snprintf(s->target_ip, sizeof(s->target_ip), "%s", (const char *)target_ip);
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
        for (int fd = 3; fd < 256; fd++) {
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
    if (pid <= 0) return -1;
    int st = 0;
    pid_t r = waitpid((pid_t)pid, &st, WNOHANG);
    if (r == 0) return 0;
    if (r < 0) { if (exit_code_out) *exit_code_out = 0; return 1; }
    if (exit_code_out) {
        if (WIFEXITED(st)) *exit_code_out = WEXITSTATUS(st);
        else if (WIFSIGNALED(st)) *exit_code_out = 128 + WTERMSIG(st);
        else *exit_code_out = 1;
    }
    return 1;
}

int32_t krun_pty_set_winsize(int32_t fd, int32_t cols, int32_t rows) {
    if (fd < 0 || cols <= 0 || rows <= 0 || cols > 1000 || rows > 1000) return -EINVAL;
    struct winsize ws;
    memset(&ws, 0, sizeof(ws));
    ws.ws_col = (unsigned short)cols;
    ws.ws_row = (unsigned short)rows;
    return (ioctl(fd, TIOCSWINSZ, &ws) == 0) ? 0 : -errno;
}

/* UDP hostPort -> podIP:containerPort forwarder */
#define KRUN_MAX_UDP_PROXIES 128
typedef struct {
    int used;
    int ufd;
    int stop_pipe[2];
    char target_ip[64];
    int target_port;
    pthread_t thr;
} KrunUdpProxySlot;

static pthread_mutex_t g_udp_proxy_mu = PTHREAD_MUTEX_INITIALIZER;
static KrunUdpProxySlot g_udp_proxies[KRUN_MAX_UDP_PROXIES];

typedef struct {
    int active;
    struct sockaddr_in client;
    int bfd;
    time_t last_seen;
} KrunUdpSession;

static void *krun_udp_proxy_loop(void *arg) {
    KrunUdpProxySlot *s = (KrunUdpProxySlot *)arg;
    struct sockaddr_in tgt;
    memset(&tgt, 0, sizeof(tgt));
    tgt.sin_family = AF_INET;
    tgt.sin_port = htons((uint16_t)s->target_port);
    if (inet_pton(AF_INET, s->target_ip, &tgt.sin_addr) != 1) return NULL;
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
                    close(sess[i].bfd); sess[i].active = 0;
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
                if (slot < 0) { close(sess[oldest].bfd); sess[oldest].active = 0; slot = oldest; }
                if (!sess[slot].active) {
                    int bfd = socket(AF_INET, SOCK_DGRAM, 0);
                    if (bfd >= 0) {
                        krun_set_nb_cloexec(bfd);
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
    for (int i = 0; i < 16; i++) { if (sess[i].active) close(sess[i].bfd); }
    return NULL;
}

int64_t krun_udp_proxy_start(const uint8_t *host_ip, int32_t host_port,
                             const uint8_t *target_ip, int32_t target_port) {
    if (!target_ip || host_port <= 0 || host_port > 65535 || target_port <= 0 || target_port > 65535) return -EINVAL;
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
    snprintf(s->target_ip, sizeof(s->target_ip), "%s", (const char *)target_ip);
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

#if defined(__linux__)
static void krun_mkdir_p(const char *path, mode_t mode) {
    char tmp[1024];
    snprintf(tmp, sizeof(tmp), "%s", path);
    size_t len = strlen(tmp);
    for (size_t i = 1; i < len; i++) {
        if (tmp[i] == '/') {
            tmp[i] = 0;
            mkdir(tmp, 0755);
            tmp[i] = '/';
        }
    }
    mkdir(tmp, mode);
}

static int krun_write_str_file(const char *path, const char *s) {
    int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC, 0644);
    if (fd < 0) return -1;
    size_t len = strlen(s);
    ssize_t w = write(fd, s, len);
    close(fd);
    return (w == (ssize_t)len) ? 0 : -1;
}

int32_t krun_linux_mount_overlay(const uint8_t *lower, const uint8_t *upper,
                                 const uint8_t *work, const uint8_t *merged) {
    char opts[4096];
    int n = snprintf(opts, sizeof(opts), "lowerdir=%s,upperdir=%s,workdir=%s",
                     (const char *)lower, (const char *)upper, (const char *)work);
    if (n <= 0 || n >= (int)sizeof(opts)) return -ENAMETOOLONG;
    if (mount("overlay", (const char *)merged, "overlay", 0, opts) != 0) return -errno;
    return 0;
}

int32_t krun_linux_umount(const uint8_t *target) {
    if (umount2((const char *)target, MNT_DETACH) != 0) return -errno;
    return 0;
}

int32_t krun_linux_netns_create(const uint8_t *ns_path) {
    const char *p = (const char *)ns_path;
    umount2(p, MNT_DETACH);
    unlink(p);
    int fd = open(p, O_CREAT | O_RDONLY | O_EXCL, 0444);
    if (fd < 0) return -errno;
    close(fd);
    int p2c[2], c2p[2];
    if (pipe(p2c) != 0 || pipe(c2p) != 0) return -errno;
    pid_t pid = fork();
    if (pid < 0) {
        int e = errno;
        close(p2c[0]); close(p2c[1]); close(c2p[0]); close(c2p[1]);
        unlink(p);
        return -e;
    }
    if (pid == 0) {
        close(p2c[1]); close(c2p[0]);
        uint8_t ok = (unshare(CLONE_NEWNET) == 0) ? 1 : 0;
        ssize_t _w = write(c2p[1], &ok, 1); (void)_w;
        uint8_t dummy = 0;
        ssize_t _r = read(p2c[0], &dummy, 1); (void)_r;
        _exit(ok ? 0 : 1);
    }
    close(p2c[0]); close(c2p[1]);
    uint8_t ok = 0;
    ssize_t _r = read(c2p[0], &ok, 1); (void)_r;
    close(c2p[0]);
    int rc = -EIO;
    if (ok == 1) {
        char proc_ns[128];
        snprintf(proc_ns, sizeof(proc_ns), "/proc/%d/ns/net", (int)pid);
        if (mount(proc_ns, p, NULL, MS_BIND, NULL) == 0) rc = 0;
        else rc = -errno;
    }
    uint8_t go = 1;
    ssize_t _w = write(p2c[1], &go, 1); (void)_w;
    close(p2c[1]);
    waitpid(pid, NULL, 0);
    if (rc != 0) unlink(p);
    return rc;
}

int32_t krun_linux_netns_remove(const uint8_t *ns_path) {
    const char *p = (const char *)ns_path;
    umount2(p, MNT_DETACH);
    unlink(p);
    return 0;
}

static void krun_bring_lo_up(void) {
    int s = socket(AF_INET, SOCK_DGRAM, 0);
    if (s < 0) return;
    struct ifreq ifr;
    memset(&ifr, 0, sizeof(ifr));
    snprintf(ifr.ifr_name, sizeof(ifr.ifr_name), "lo");
    if (ioctl(s, SIOCGIFFLAGS, &ifr) == 0) {
        ifr.ifr_flags |= IFF_UP | IFF_RUNNING;
        ioctl(s, SIOCSIFFLAGS, &ifr);
    }
    close(s);
}

static int krun_cap_is_allowed(int cap) {
    switch (cap) {
        case CAP_CHOWN:
        case CAP_DAC_OVERRIDE:
        case CAP_FOWNER:
        case CAP_FSETID:
        case CAP_KILL:
        case CAP_SETGID:
        case CAP_SETUID:
        case CAP_NET_BIND_SERVICE:
        case CAP_SYS_CHROOT:
        case CAP_AUDIT_WRITE:
            return 1;
        default:
            return 0;
    }
}

static void krun_drop_caps_and_seccomp(int no_new_privs) {
    for (int cap = 0; cap <= 63; cap++) {
        if (!krun_cap_is_allowed(cap)) {
            prctl(PR_CAPBSET_DROP, cap, 0, 0, 0);
        }
    }
    uint32_t mask0 = 0, mask1 = 0;
    for (int cap = 0; cap < 32; cap++) if (krun_cap_is_allowed(cap)) mask0 |= (1u << cap);
    for (int cap = 32; cap < 64; cap++) if (krun_cap_is_allowed(cap)) mask1 |= (1u << (cap - 32));
    struct __user_cap_header_struct hdr;
    struct __user_cap_data_struct data[2];
    memset(&hdr, 0, sizeof(hdr));
    memset(data, 0, sizeof(data));
    hdr.version = _LINUX_CAPABILITY_VERSION_3;
    hdr.pid = 0;
    data[0].effective = mask0; data[0].permitted = mask0; data[0].inheritable = 0;
    data[1].effective = mask1; data[1].permitted = mask1; data[1].inheritable = 0;
    syscall(SYS_capset, &hdr, data);

    if (no_new_privs) {
        prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0);
    }
    if (no_new_privs) {
        // Minimal seccomp-bpf denylist blocking host kernel / mount / ptrace / module / reboot abuse.
#if defined(__aarch64__)
        const uint32_t expected_arch = AUDIT_ARCH_AARCH64;
#elif defined(__x86_64__)
        const uint32_t expected_arch = AUDIT_ARCH_X86_64;
#else
        const uint32_t expected_arch = 0;
#endif
        if (expected_arch != 0) {
            uint32_t deny[24];
            size_t nd = 0;
#ifdef __NR_kexec_load
            deny[nd++] = __NR_kexec_load;
#endif
#ifdef __NR_init_module
            deny[nd++] = __NR_init_module;
#endif
#ifdef __NR_finit_module
            deny[nd++] = __NR_finit_module;
#endif
#ifdef __NR_delete_module
            deny[nd++] = __NR_delete_module;
#endif
#ifdef __NR_mount
            deny[nd++] = __NR_mount;
#endif
#ifdef __NR_umount2
            deny[nd++] = __NR_umount2;
#endif
#ifdef __NR_pivot_root
            deny[nd++] = __NR_pivot_root;
#endif
#ifdef __NR_ptrace
            deny[nd++] = __NR_ptrace;
#endif
#ifdef __NR_bpf
            deny[nd++] = __NR_bpf;
#endif
#ifdef __NR_perf_event_open
            deny[nd++] = __NR_perf_event_open;
#endif
#ifdef __NR_acct
            deny[nd++] = __NR_acct;
#endif
#ifdef __NR_clock_settime
            deny[nd++] = __NR_clock_settime;
#endif
#ifdef __NR_settimeofday
            deny[nd++] = __NR_settimeofday;
#endif
#ifdef __NR_swapon
            deny[nd++] = __NR_swapon;
#endif
#ifdef __NR_swapoff
            deny[nd++] = __NR_swapoff;
#endif
#ifdef __NR_reboot
            deny[nd++] = __NR_reboot;
#endif
#ifdef __NR_keyctl
            deny[nd++] = __NR_keyctl;
#endif
            struct sock_filter filt[64];
            size_t k = 0;
            filt[k++] = (struct sock_filter)BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, arch));
            filt[k++] = (struct sock_filter)BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, expected_arch, 1, 0);
            filt[k++] = (struct sock_filter)BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW);
            filt[k++] = (struct sock_filter)BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, nr));
            for (size_t i = 0; i < nd && k + 2 < 62; i++) {
                filt[k++] = (struct sock_filter)BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, deny[i], 0, 1);
                filt[k++] = (struct sock_filter)BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | EPERM);
            }
            filt[k++] = (struct sock_filter)BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW);
            struct sock_fprog prog = { (unsigned short)k, filt };
            prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER, &prog);
        }
    }
}

static void krun_resolve_exec_path(const char *prog, char **envp, char *out, size_t out_cap) {
    if (strchr(prog, '/')) {
        snprintf(out, out_cap, "%s", prog);
        return;
    }
    const char *path_val = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin";
    if (envp) {
        for (int i = 0; envp[i]; i++) {
            if (strncmp(envp[i], "PATH=", 5) == 0) { path_val = envp[i] + 5; break; }
        }
    }
    const char *p = path_val;
    while (*p) {
        const char *colon = strchr(p, ':');
        size_t dlen = colon ? (size_t)(colon - p) : strlen(p);
        if (dlen > 0 && dlen + 1 + strlen(prog) + 1 < out_cap) {
            memcpy(out, p, dlen);
            out[dlen] = '/';
            strcpy(out + dlen + 1, prog);
            if (access(out, X_OK) == 0) return;
        }
        if (!colon) break;
        p = colon + 1;
    }
    snprintf(out, out_cap, "%s", prog);
}

static void krun_bind_dev_node(const char *rootfs, const char *name) {
    char host_p[256], cont_p[1024];
    snprintf(host_p, sizeof(host_p), "/dev/%s", name);
    snprintf(cont_p, sizeof(cont_p), "%s/dev/%s", rootfs, name);
    int fd = open(cont_p, O_CREAT | O_WRONLY, 0666);
    if (fd >= 0) close(fd);
    mount(host_p, cont_p, NULL, MS_BIND, NULL);
}

static volatile sig_atomic_t g_mon_reopen_log = 0;
static volatile sig_atomic_t g_mon_term = 0;
static void krun_mon_sigusr1(int sig) { (void)sig; g_mon_reopen_log = 1; }
static void krun_mon_sigterm(int sig) { (void)sig; g_mon_term = 1; }

typedef struct {
    const char *path;
    int fd;
    int64_t cur_bytes;
    int64_t max_bytes;
    int32_t max_files;
} KrunLogWriter;

static void krun_cri_log_rotate(KrunLogWriter *lw) {
    if (!lw || !lw->path || lw->max_files <= 0) return;
    if (lw->fd >= 0) { close(lw->fd); lw->fd = -1; }
    char oldp[1100], newp[1100];
    snprintf(oldp, sizeof(oldp), "%s.%d", lw->path, (int)lw->max_files);
    unlink(oldp);
    for (int i = lw->max_files - 1; i >= 1; i--) {
        snprintf(oldp, sizeof(oldp), "%s.%d", lw->path, i);
        snprintf(newp, sizeof(newp), "%s.%d", lw->path, i + 1);
        rename(oldp, newp);
    }
    snprintf(newp, sizeof(newp), "%s.1", lw->path);
    rename(lw->path, newp);
    lw->fd = open(lw->path, O_WRONLY | O_CREAT | O_TRUNC, 0640);
    lw->cur_bytes = 0;
}

static void krun_cri_log_flush_line(KrunLogWriter *lw, const char *stream, const uint8_t *line, size_t len) {
    if (!lw || lw->fd < 0) return;
    uint8_t ts[48];
    int tlen = krun_timestamp_rfc3339_ns(ts, sizeof(ts));
    if (tlen <= 0) { memcpy(ts, "1970-01-01T00:00:00.000000000Z", 30); tlen = 30; }
    char hdr[96];
    int hlen = snprintf(hdr, sizeof(hdr), "%.*s %s F ", tlen, (const char *)ts, stream);
    int64_t total = (hlen > 0 ? (int64_t)hlen : 0) + (int64_t)len + 1;
    if (lw->max_bytes > 0 && lw->cur_bytes > 0 && lw->cur_bytes + total > lw->max_bytes) {
        krun_cri_log_rotate(lw);
        if (lw->fd < 0) return;
    }
    if (hlen > 0) { ssize_t _w = write(lw->fd, hdr, (size_t)hlen); if (_w > 0) lw->cur_bytes += _w; }
    if (len > 0) { ssize_t _w = write(lw->fd, line, len); if (_w > 0) lw->cur_bytes += _w; }
    uint8_t nl = '\n';
    ssize_t _w = write(lw->fd, &nl, 1); if (_w > 0) lw->cur_bytes += _w;
}

static void krun_cri_log_feed(KrunLogWriter *lw, const char *stream, uint8_t *acc, size_t *acc_len, size_t acc_cap,
                              const uint8_t *buf, size_t n) {
    for (size_t i = 0; i < n; i++) {
        uint8_t c = buf[i];
        if (c == '\n') {
            size_t l = *acc_len;
            if (l > 0 && acc[l - 1] == '\r') l--;
            krun_cri_log_flush_line(lw, stream, acc, l);
            *acc_len = 0;
        } else {
            if (*acc_len >= acc_cap) {
                krun_cri_log_flush_line(lw, stream, acc, *acc_len);
                *acc_len = 0;
            }
            acc[(*acc_len)++] = c;
        }
    }
}

static int64_t krun_read_cg_key_i64(const char *path, const char *key) {
    int fd = open(path, O_RDONLY);
    if (fd < 0) return 0;
    char buf[4096];
    ssize_t n = read(fd, buf, sizeof(buf) - 1);
    close(fd);
    if (n <= 0) return 0;
    buf[n] = 0;
    if (!key || !key[0]) return strtoll(buf, NULL, 10);
    size_t klen = strlen(key);
    char *p = buf;
    while (*p) {
        if (strncmp(p, key, klen) == 0 && (p[klen] == ' ' || p[klen] == '\t')) {
            return strtoll(p + klen + 1, NULL, 10);
        }
        char *nl = strchr(p, '\n');
        if (!nl) break;
        p = nl + 1;
    }
    return 0;
}

int32_t krun_linux_container_spawn(
    const uint8_t *rootfs, const uint8_t *netns_path, const uint8_t *hostname,
    const uint8_t *pod_ip, const uint8_t *workdir, int32_t uid, int32_t gid,
    const uint8_t *argv_nul, int64_t argv_len,
    const uint8_t *env_nul, int64_t env_len,
    const uint8_t *binds_nul, int64_t binds_len,
    const uint8_t *extra_hosts_nul, int64_t extra_hosts_len,
    const uint8_t *log_path, const uint8_t *exit_file,
    const uint8_t *cgroup_dir, int64_t pids_max, int64_t mem_max,
    int64_t cpu_quota, int64_t cpu_period, int64_t max_log_bytes,
    int32_t spawn_flags, int32_t *mon_pid_out)
{
    int32_t no_new_privs = (spawn_flags & 1) ? 1 : 0;
    int32_t readonly_rootfs = (spawn_flags & 2) ? 1 : 0;
    int32_t use_userns = (spawn_flags & 4) ? 1 : 0;
    int32_t max_log_files = (spawn_flags >> 8) & 0xff;
    if (max_log_files <= 0) max_log_files = 5;
    if (max_log_bytes <= 0) max_log_bytes = 10485760; /* 10 MiB default */
    (void)use_userns;
    if (!rootfs || !rootfs[0] || !argv_nul || argv_len <= 0) return -EINVAL;
    if (mon_pid_out) *mon_pid_out = 0;

    int sync_c2p[2], sync_p2c[2];
    if (pipe(sync_c2p) != 0) return -errno;
    if (pipe(sync_p2c) != 0) { int e = errno; close(sync_c2p[0]); close(sync_c2p[1]); return -e; }

    // Double-fork so Monitor is cleanly detached (no zombie accumulation in daemon).
    pid_t mid = fork();
    if (mid < 0) {
        int e = errno;
        close(sync_c2p[0]); close(sync_c2p[1]); close(sync_p2c[0]); close(sync_p2c[1]);
        return -e;
    }
    if (mid == 0) {
        pid_t mon = fork();
        if (mon < 0) _exit(1);
        if (mon > 0) _exit(0);

        // --- Monitor Process (stays in host mount/net/uts/ipc ns; unshares PID ns for child!) ---
        setsid();
        prctl(PR_SET_NAME, "krun-conmon", 0, 0, 0);
        close(sync_c2p[0]);
        close(sync_p2c[1]);
        // Close all inherited daemon sockets/fds so Monitor never holds CRI/Docker listeners open!
        for (int fd = 3; fd < 256; fd++) {
            if (fd != sync_c2p[1] && fd != sync_p2c[0]) close(fd);
        }
        signal(SIGPIPE, SIG_IGN);
        signal(SIGUSR1, krun_mon_sigusr1);
        signal(SIGTERM, krun_mon_sigterm);

        int out_p[2], err_p[2], ex_p[2];
        if (pipe(out_p) != 0 || pipe(err_p) != 0 || pipe(ex_p) != 0) {
            int32_t resp[2] = { -errno, 0 };
            ssize_t _w = write(sync_c2p[1], resp, sizeof(resp)); (void)_w;
            _exit(1);
        }
        fcntl(ex_p[1], F_SETFD, FD_CLOEXEC);

        if (unshare(CLONE_NEWPID) != 0) {
            int32_t resp[2] = { -errno, 0 };
            ssize_t _w = write(sync_c2p[1], resp, sizeof(resp)); (void)_w;
            _exit(1);
        }

        pid_t cpid = fork();
        if (cpid < 0) {
            int32_t resp[2] = { -errno, 0 };
            ssize_t _w = write(sync_c2p[1], resp, sizeof(resp)); (void)_w;
            _exit(1);
        }
        if (cpid == 0) {
            // --- Container Init (PID 1 inside new PID namespace) ---
            close(sync_c2p[1]);
            close(out_p[0]); close(err_p[0]); close(ex_p[0]);

            // Wait for parent daemon to place us into cgroup2 (if enabled)
            uint8_t go = 0;
            ssize_t _rg = read(sync_p2c[0], &go, 1); (void)_rg;
            close(sync_p2c[0]);

            if (unshare(CLONE_NEWNS | CLONE_NEWIPC | CLONE_NEWUTS) != 0) {
                int e = errno; ssize_t _w = write(ex_p[1], &e, sizeof(e)); (void)_w; _exit(127);
            }
            if (netns_path && netns_path[0]) {
                int nfd = open((const char *)netns_path, O_RDONLY);
                if (nfd < 0 || setns(nfd, CLONE_NEWNET) != 0) {
                    int e = errno; if (nfd >= 0) close(nfd);
                    ssize_t _w = write(ex_p[1], &e, sizeof(e)); (void)_w; _exit(127);
                }
                close(nfd);
            } else {
                if (unshare(CLONE_NEWNET) == 0) krun_bring_lo_up();
            }

            if (mount(NULL, "/", NULL, MS_REC | MS_PRIVATE, NULL) != 0) {
                int e = errno; ssize_t _w = write(ex_p[1], &e, sizeof(e)); (void)_w; _exit(127);
            }

            const char *rf = (const char *)rootfs;
            if (mount(rf, rf, NULL, MS_BIND | MS_REC, NULL) != 0) {
                int e = errno; ssize_t _w = write(ex_p[1], &e, sizeof(e)); (void)_w; _exit(127);
            }

            // Prepare /proc, /sys, /dev, /dev/pts, /dev/shm, /tmp, /etc/hosts, /etc/resolv.conf
            char pbuf[1024];
            snprintf(pbuf, sizeof(pbuf), "%s/proc", rf); krun_mkdir_p(pbuf, 0555);
            mount("proc", pbuf, "proc", MS_NOSUID | MS_NODEV | MS_NOEXEC, NULL);

            snprintf(pbuf, sizeof(pbuf), "%s/sys", rf); krun_mkdir_p(pbuf, 0555);
            mount("sysfs", pbuf, "sysfs", MS_RDONLY | MS_NOSUID | MS_NODEV | MS_NOEXEC, NULL);

            snprintf(pbuf, sizeof(pbuf), "%s/dev", rf); krun_mkdir_p(pbuf, 0755);
            mount("tmpfs", pbuf, "tmpfs", MS_NOSUID | MS_STRICTATIME, "mode=755,size=65536k");

            snprintf(pbuf, sizeof(pbuf), "%s/dev/pts", rf); mkdir(pbuf, 0755);
            mount("devpts", pbuf, "devpts", MS_NOSUID | MS_NOEXEC, "newinstance,ptmxmode=0666,mode=0620");

            snprintf(pbuf, sizeof(pbuf), "%s/dev/shm", rf); mkdir(pbuf, 01777);
            mount("tmpfs", pbuf, "tmpfs", MS_NOSUID | MS_NODEV | MS_NOEXEC, "mode=1777,size=268435456");

            krun_bind_dev_node(rf, "null");
            krun_bind_dev_node(rf, "zero");
            krun_bind_dev_node(rf, "full");
            krun_bind_dev_node(rf, "random");
            krun_bind_dev_node(rf, "urandom");
            krun_bind_dev_node(rf, "tty");

            int _ign = 0;
            snprintf(pbuf, sizeof(pbuf), "%s/dev/fd", rf); _ign |= symlink("/proc/self/fd", pbuf);
            snprintf(pbuf, sizeof(pbuf), "%s/dev/stdin", rf); _ign |= symlink("/proc/self/fd/0", pbuf);
            snprintf(pbuf, sizeof(pbuf), "%s/dev/stdout", rf); _ign |= symlink("/proc/self/fd/1", pbuf);
            snprintf(pbuf, sizeof(pbuf), "%s/dev/stderr", rf); _ign |= symlink("/proc/self/fd/2", pbuf);
            snprintf(pbuf, sizeof(pbuf), "%s/dev/ptmx", rf); _ign |= symlink("pts/ptmx", pbuf);
            (void)_ign;

            snprintf(pbuf, sizeof(pbuf), "%s/tmp", rf); krun_mkdir_p(pbuf, 01777); chmod(pbuf, 01777);
            snprintf(pbuf, sizeof(pbuf), "%s/run", rf); krun_mkdir_p(pbuf, 0755);
            snprintf(pbuf, sizeof(pbuf), "%s/var/run/postgresql", rf);
            {
                char pg_check[1024];
                snprintf(pg_check, sizeof(pg_check), "%s/usr/lib/postgresql", rf);
                struct stat pst;
                if (stat(pg_check, &pst) == 0) { krun_mkdir_p(pbuf, 0777); chmod(pbuf, 0777); }
            }

            // /etc/hosts & /etc/resolv.conf
            snprintf(pbuf, sizeof(pbuf), "%s/etc", rf); krun_mkdir_p(pbuf, 0755);
            const char *hn = (hostname && hostname[0]) ? (const char *)hostname : "krun-pod";
            {
                char hpath[1024];
                snprintf(hpath, sizeof(hpath), "%s/etc/hosts", rf);
                unlink(hpath);
                int hfd = open(hpath, O_WRONLY | O_CREAT | O_TRUNC, 0644);
                if (hfd >= 0) {
                    char hbuf[4096];
                    int hl = snprintf(hbuf, sizeof(hbuf), "127.0.0.1\tlocalhost %s\n::1\tlocalhost\n", hn);
                    if (hl > 0) { ssize_t _w = write(hfd, hbuf, (size_t)hl); (void)_w; }
                    if (pod_ip && pod_ip[0]) {
                        hl = snprintf(hbuf, sizeof(hbuf), "%s\t%s\n", (const char *)pod_ip, hn);
                        if (hl > 0) { ssize_t _w = write(hfd, hbuf, (size_t)hl); (void)_w; }
                    }
                    if (extra_hosts_nul && extra_hosts_len > 0) {
                        for (int64_t i = 0; i < extra_hosts_len; ) {
                            int64_t e = i;
                            while (e < extra_hosts_len && extra_hosts_nul[e] != 0) e++;
                            if (e > i) {
                                ssize_t _w1 = write(hfd, extra_hosts_nul + i, (size_t)(e - i)); (void)_w1;
                                uint8_t nl = '\n';
                                ssize_t _w2 = write(hfd, &nl, 1); (void)_w2;
                            }
                            i = e + 1;
                        }
                    }
                    close(hfd);
                }
                // Copy host /etc/resolv.conf if valid non-loopback, else fallback 8.8.8.8
                char rpath[1024];
                snprintf(rpath, sizeof(rpath), "%s/etc/resolv.conf", rf);
                unlink(rpath);
                int rsrc = open("/etc/resolv.conf", O_RDONLY);
                int rdst = open(rpath, O_WRONLY | O_CREAT | O_TRUNC, 0644);
                if (rdst >= 0) {
                    char rbuf[4096];
                    ssize_t rn = (rsrc >= 0) ? read(rsrc, rbuf, sizeof(rbuf) - 1) : -1;
                    if (rn > 0) {
                        rbuf[rn] = 0;
                        if (strstr(rbuf, "127.0.0.53") || strstr(rbuf, "127.0.0.1")) {
                            const char *fb = "nameserver 8.8.8.8\nnameserver 1.1.1.1\n";
                            ssize_t _w = write(rdst, fb, strlen(fb)); (void)_w;
                        } else {
                            ssize_t _w = write(rdst, rbuf, (size_t)rn); (void)_w;
                        }
                    } else {
                        const char *fb = "nameserver 8.8.8.8\nnameserver 1.1.1.1\n";
                        ssize_t _w = write(rdst, fb, strlen(fb)); (void)_w;
                    }
                    close(rdst);
                }
                if (rsrc >= 0) close(rsrc);
            }

            // Apply user bind mounts ("host_src\tcontainer_dst\t0_or_1\0")
            if (binds_nul && binds_len > 0) {
                for (int64_t i = 0; i < binds_len; ) {
                    int64_t e = i;
                    while (e < binds_len && binds_nul[e] != 0) e++;
                    if (e > i) {
                        char spec[2048];
                        size_t sl = (size_t)(e - i);
                        if (sl < sizeof(spec)) {
                            memcpy(spec, binds_nul + i, sl); spec[sl] = 0;
                            char *t1 = strchr(spec, '\t');
                            if (t1) {
                                *t1 = 0;
                                char *dst_rel = t1 + 1;
                                char *t2 = strchr(dst_rel, '\t');
                                int ro = 0;
                                if (t2) { *t2 = 0; ro = (t2[1] == '1'); }
                                char full_dst[1024];
                                snprintf(full_dst, sizeof(full_dst), "%s%s", rf, dst_rel);
                                struct stat sst;
                                if (stat(spec, &sst) == 0 && !S_ISDIR(sst.st_mode)) {
                                    char *ls = strrchr(full_dst, '/');
                                    if (ls) { *ls = 0; krun_mkdir_p(full_dst, 0755); *ls = '/'; }
                                    int ffd = open(full_dst, O_CREAT | O_WRONLY, 0644);
                                    if (ffd >= 0) close(ffd);
                                } else {
                                    krun_mkdir_p(full_dst, 0755);
                                }
                                if (mount(spec, full_dst, NULL, MS_BIND | MS_REC, NULL) != 0) {
                                    int er = errno; ssize_t _w = write(ex_p[1], &er, sizeof(er)); (void)_w; _exit(127);
                                }
                                if (ro) {
                                    mount(NULL, full_dst, NULL, MS_BIND | MS_REMOUNT | MS_RDONLY, NULL);
                                }
                            }
                        }
                    }
                    i = e + 1;
                }
            }

            // pivot_root into container rootfs
            char oldroot[1024];
            snprintf(oldroot, sizeof(oldroot), "%s/.krun_oldroot", rf);
            mkdir(oldroot, 0700);
            if (syscall(SYS_pivot_root, rf, oldroot) == 0) {
                if (chdir("/") != 0) _exit(127);
                umount2("/.krun_oldroot", MNT_DETACH);
                rmdir("/.krun_oldroot");
            } else {
                if (chroot(rf) != 0 || chdir("/") != 0) {
                    int er = errno; ssize_t _w = write(ex_p[1], &er, sizeof(er)); (void)_w; _exit(127);
                }
            }
            if (readonly_rootfs) {
                /* Remount root filesystem read-only while leaving mounted volumes/tmp/dev/shm writable */
                (void)mount(NULL, "/", NULL, MS_REMOUNT | MS_BIND | MS_RDONLY, NULL);
            }

            int _shn = sethostname(hn, strlen(hn)); (void)_shn;

            int dn = open("/dev/null", O_RDONLY);
            if (dn >= 0) { dup2(dn, 0); if (dn > 2) close(dn); }
            dup2(out_p[1], 1);
            dup2(err_p[1], 2);
            close(out_p[1]); close(err_p[1]);

            // Close any stray inherited fds except ex_p[1]
            for (int fd = 3; fd < 256; fd++) {
                if (fd != ex_p[1]) close(fd);
            }

            char **argv_v = krun_split_nul(argv_nul, argv_len, NULL);
            char **env_v = (env_nul && env_len > 0) ? krun_split_nul(env_nul, env_len, NULL) : NULL;
            if (!argv_v || !argv_v[0]) { int er = EINVAL; ssize_t _w = write(ex_p[1], &er, sizeof(er)); (void)_w; _exit(127); }

            // Resolve executable before dropping caps/uid if needed, then switch cwd & uid/gid & harden
            const char *wd = (workdir && workdir[0]) ? (const char *)workdir : "/";
            if (chdir(wd) != 0) { int _cd = chdir("/"); (void)_cd; }

            char resolved[1024];
            krun_resolve_exec_path(argv_v[0], env_v, resolved, sizeof(resolved));

            if (uid > 0 || gid > 0) {
                setgroups(0, NULL);
                if (gid >= 0 && setgid((gid_t)gid) != 0) { int er = errno; ssize_t _w = write(ex_p[1], &er, sizeof(er)); (void)_w; _exit(127); }
                if (uid >= 0 && setuid((uid_t)uid) != 0) { int er = errno; ssize_t _w = write(ex_p[1], &er, sizeof(er)); (void)_w; _exit(127); }
            }
            krun_drop_caps_and_seccomp(no_new_privs);

            if (env_v) execve(resolved, argv_v, env_v);
            else { char *def_env[] = { "PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin", NULL }; execve(resolved, argv_v, def_env); }
            int er = errno;
            ssize_t _w = write(ex_p[1], &er, sizeof(er)); (void)_w;
            _exit(127);
        }

        // --- Monitor continues ---
        close(out_p[1]); close(err_p[1]); close(ex_p[1]);
        close(sync_p2c[0]);

        // First report cpid & mon_pid to parent so parent puts cpid in cgroup2 and releases sync_p2c
        int32_t pids[2] = { (int32_t)cpid, (int32_t)getpid() };
        ssize_t _wp = write(sync_c2p[1], pids, sizeof(pids)); (void)_wp;

        // Wait for exec_err_pipe: EOF => execve succeeded; 4 bytes => execve errno!
        int ex_err = 0;
        ssize_t en = read(ex_p[0], &ex_err, sizeof(ex_err));
        close(ex_p[0]);
        int32_t exec_rc = (en == (ssize_t)sizeof(ex_err)) ? -ex_err : 0;
        ssize_t _we = write(sync_c2p[1], &exec_rc, sizeof(exec_rc)); (void)_we;
        close(sync_c2p[1]);

        if (exec_rc != 0) {
            waitpid(cpid, NULL, 0);
            close(out_p[0]); close(err_p[0]);
            _exit(1);
        }

        // Pump stdout/stderr to CRI log file with bounded log rotation & SIGUSR1 reopen
        krun_set_nb_cloexec(out_p[0]);
        krun_set_nb_cloexec(err_p[0]);
        const char *lpath = (log_path && log_path[0]) ? (const char *)log_path : NULL;
        KrunLogWriter lw = { lpath, -1, 0, max_log_bytes, max_log_files };
        if (lpath) {
            lw.fd = open(lpath, O_WRONLY | O_CREAT | O_APPEND, 0640);
            struct stat lst;
            if (lw.fd >= 0 && fstat(lw.fd, &lst) == 0) lw.cur_bytes = (int64_t)lst.st_size;
        }
        uint8_t out_acc[8192], err_acc[8192], rbuf[8192];
        size_t out_al = 0, err_al = 0;
        int out_open = 1, err_open = 1;
        int exited = 0, exit_code = 0;

        while (out_open || err_open || !exited) {
            if (g_mon_reopen_log && lpath) {
                g_mon_reopen_log = 0;
                if (lw.fd >= 0) close(lw.fd);
                lw.fd = open(lpath, O_WRONLY | O_CREAT | O_APPEND, 0640);
                lw.cur_bytes = 0;
                struct stat lst;
                if (lw.fd >= 0 && fstat(lw.fd, &lst) == 0) lw.cur_bytes = (int64_t)lst.st_size;
            }
            if (g_mon_term) {
                g_mon_term = 0;
                kill(cpid, SIGTERM);
            }
            struct pollfd pfds[2];
            int n = 0, oi = -1, ei = -1;
            if (out_open) { oi = n; pfds[n].fd = out_p[0]; pfds[n].events = POLLIN; pfds[n].revents = 0; n++; }
            if (err_open) { ei = n; pfds[n].fd = err_p[0]; pfds[n].events = POLLIN; pfds[n].revents = 0; n++; }
            if (n > 0) {
                int pr = poll(pfds, (nfds_t)n, 200);
                if (pr > 0) {
                    if (oi >= 0 && (pfds[oi].revents & (POLLIN | POLLHUP | POLLERR))) {
                        for (;;) {
                            ssize_t r = read(out_p[0], rbuf, sizeof(rbuf));
                            if (r > 0) krun_cri_log_feed(&lw, "stdout", out_acc, &out_al, sizeof(out_acc), rbuf, (size_t)r);
                            else if (r == 0) { out_open = 0; close(out_p[0]); break; }
                            else { if (errno != EAGAIN && errno != EWOULDBLOCK) { out_open = 0; close(out_p[0]); } break; }
                        }
                    }
                    if (ei >= 0 && (pfds[ei].revents & (POLLIN | POLLHUP | POLLERR))) {
                        for (;;) {
                            ssize_t r = read(err_p[0], rbuf, sizeof(rbuf));
                            if (r > 0) krun_cri_log_feed(&lw, "stderr", err_acc, &err_al, sizeof(err_acc), rbuf, (size_t)r);
                            else if (r == 0) { err_open = 0; close(err_p[0]); break; }
                            else { if (errno != EAGAIN && errno != EWOULDBLOCK) { err_open = 0; close(err_p[0]); } break; }
                        }
                    }
                }
            } else {
                usleep(20000);
            }
            if (!exited) {
                int st = 0;
                pid_t wr = waitpid(cpid, &st, WNOHANG);
                if (wr == cpid) {
                    exited = 1;
                    if (WIFEXITED(st)) exit_code = WEXITSTATUS(st);
                    else if (WIFSIGNALED(st)) exit_code = 128 + WTERMSIG(st);
                } else if (wr < 0 && errno == ECHILD) {
                    exited = 1;
                }
            }
        }
        if (out_al > 0) krun_cri_log_flush_line(&lw, "stdout", out_acc, out_al);
        if (err_al > 0) krun_cri_log_flush_line(&lw, "stderr", err_acc, err_al);
        if (lw.fd >= 0) close(lw.fd);
        int oom_killed = 0;
        if (cgroup_dir && cgroup_dir[0]) {
            char evpath[1024];
            snprintf(evpath, sizeof(evpath), "%s/memory.events", (const char *)cgroup_dir);
            if (krun_read_cg_key_i64(evpath, "oom_kill") > 0) oom_killed = 1;
        }
        if (exit_file && exit_file[0]) {
            char ebuf[48], tmpf[1040];
            snprintf(ebuf, sizeof(ebuf), "%d %d\n", exit_code, oom_killed);
            snprintf(tmpf, sizeof(tmpf), "%s.tmp", (const char *)exit_file);
            if (krun_write_str_file(tmpf, ebuf) == 0) {
                rename(tmpf, (const char *)exit_file);
            } else {
                krun_write_str_file((const char *)exit_file, ebuf);
            }
        }
        _exit(0);
    }

    // --- Parent Daemon ---
    close(sync_c2p[1]);
    close(sync_p2c[0]);
    waitpid(mid, NULL, 0);

    int32_t pids[2] = { -EIO, 0 };
    ssize_t rn = read(sync_c2p[0], pids, sizeof(pids));
    if (rn != (ssize_t)sizeof(pids) || pids[0] <= 0) {
        close(sync_c2p[0]); close(sync_p2c[1]);
        return (pids[0] < 0) ? pids[0] : -EIO;
    }
    int32_t cpid = pids[0];
    int32_t mpid = pids[1];

    // Configure cgroup v2 for cpid BEFORE releasing child to exec!
    if (cgroup_dir && cgroup_dir[0]) {
        const char *cg = (const char *)cgroup_dir;
        mkdir(cg, 0755);
        char fpath[1024], vbuf[64];
        int64_t pmax = (pids_max > 0) ? pids_max : 512;
        snprintf(fpath, sizeof(fpath), "%s/pids.max", cg);
        snprintf(vbuf, sizeof(vbuf), "%lld", (long long)pmax);
        krun_write_str_file(fpath, vbuf);
        if (mem_max > 0) {
            snprintf(fpath, sizeof(fpath), "%s/memory.max", cg);
            snprintf(vbuf, sizeof(vbuf), "%lld", (long long)mem_max);
            krun_write_str_file(fpath, vbuf);
            snprintf(fpath, sizeof(fpath), "%s/memory.swap.max", cg);
            krun_write_str_file(fpath, "0");
        }
        if (cpu_quota > 0) {
            int64_t cp = (cpu_period >= 1000 && cpu_period <= 1000000) ? cpu_period : 100000;
            snprintf(fpath, sizeof(fpath), "%s/cpu.max", cg);
            snprintf(vbuf, sizeof(vbuf), "%lld %lld", (long long)cpu_quota, (long long)cp);
            krun_write_str_file(fpath, vbuf);
        }
        snprintf(fpath, sizeof(fpath), "%s/cgroup.procs", cg);
        snprintf(vbuf, sizeof(vbuf), "%d", (int)cpid);
        krun_write_str_file(fpath, vbuf);
    }

    // Release child init
    uint8_t go = 1;
    ssize_t _wg = write(sync_p2c[1], &go, 1); (void)_wg;
    close(sync_p2c[1]);

    // Wait for execve confirmation
    int32_t exec_rc = -EIO;
    ssize_t en = read(sync_c2p[0], &exec_rc, sizeof(exec_rc));
    close(sync_c2p[0]);
    if (en != (ssize_t)sizeof(exec_rc) || exec_rc != 0) {
        return (exec_rc < 0) ? exec_rc : -EIO;
    }
    if (mon_pid_out) *mon_pid_out = mpid;
    return cpid;
}

int32_t krun_linux_container_stop(int32_t pid, int32_t mon_pid, const uint8_t *cgroup_dir, int32_t timeout_sec) {
    if (timeout_sec < 0) timeout_sec = 0;
    if (pid > 0 && kill((pid_t)pid, 0) == 0) {
        kill((pid_t)pid, SIGTERM);
        int loops = (timeout_sec > 0) ? (timeout_sec * 20) : 5;
        for (int i = 0; i < loops; i++) {
            if (kill((pid_t)pid, 0) != 0) break;
            usleep(50000);
        }
        if (kill((pid_t)pid, 0) == 0) {
            if (cgroup_dir && cgroup_dir[0]) {
                char kf[1024];
                snprintf(kf, sizeof(kf), "%s/cgroup.kill", (const char *)cgroup_dir);
                krun_write_str_file(kf, "1");
            }
            kill((pid_t)pid, SIGKILL);
            for (int i = 0; i < 40; i++) {
                if (kill((pid_t)pid, 0) != 0) break;
                usleep(50000);
            }
        }
    }
    // Wait briefly for monitor to flush logs & exit file
    if (mon_pid > 0) {
        for (int i = 0; i < 40; i++) {
            if (kill((pid_t)mon_pid, 0) != 0) break;
            usleep(25000);
        }
        if (kill((pid_t)mon_pid, 0) == 0) kill((pid_t)mon_pid, SIGKILL);
    }
    if (cgroup_dir && cgroup_dir[0]) {
        char kf[1024];
        snprintf(kf, sizeof(kf), "%s/cgroup.kill", (const char *)cgroup_dir);
        krun_write_str_file(kf, "1");
        rmdir((const char *)cgroup_dir);
    }
    return 0;
}

int32_t krun_linux_container_exec(
    int32_t target_pid, const uint8_t *workdir, int32_t uid, int32_t gid,
    const uint8_t *argv_nul, int64_t argv_len,
    const uint8_t *env_nul, int64_t env_len,
    int32_t timeout_ms,
    uint8_t *out_buf, int64_t out_cap, int64_t *out_len,
    uint8_t *err_buf, int64_t err_cap, int64_t *err_len,
    int32_t *exit_code_out)
{
    if (out_len) *out_len = 0;
    if (err_len) *err_len = 0;
    if (exit_code_out) *exit_code_out = -1;
    if (target_pid <= 0 || !argv_nul || argv_len <= 0) return -EINVAL;
    if (kill((pid_t)target_pid, 0) != 0) return -ESRCH;

    // Read container's /proc/<target_pid>/environ before entering mount ns
    uint8_t base_env[32768];
    int64_t base_env_len = 0;
    {
        char epath[128];
        snprintf(epath, sizeof(epath), "/proc/%d/environ", (int)target_pid);
        int efd = open(epath, O_RDONLY);
        if (efd >= 0) {
            ssize_t r = read(efd, base_env, sizeof(base_env) - 1);
            if (r > 0) base_env_len = (int64_t)r;
            close(efd);
        }
    }

    int out_p[2], err_p[2];
    if (pipe(out_p) != 0 || pipe(err_p) != 0) return -errno;

    pid_t helper = fork();
    if (helper < 0) {
        int e = errno;
        close(out_p[0]); close(out_p[1]); close(err_p[0]); close(err_p[1]);
        return -e;
    }
    if (helper == 0) {
        close(out_p[0]); close(err_p[0]);
        char p_ipc[128], p_uts[128], p_net[128], p_pid[128], p_mnt[128];
        snprintf(p_ipc, sizeof(p_ipc), "/proc/%d/ns/ipc", (int)target_pid);
        snprintf(p_uts, sizeof(p_uts), "/proc/%d/ns/uts", (int)target_pid);
        snprintf(p_net, sizeof(p_net), "/proc/%d/ns/net", (int)target_pid);
        snprintf(p_pid, sizeof(p_pid), "/proc/%d/ns/pid", (int)target_pid);
        snprintf(p_mnt, sizeof(p_mnt), "/proc/%d/ns/mnt", (int)target_pid);

        int f_ipc = open(p_ipc, O_RDONLY);
        int f_uts = open(p_uts, O_RDONLY);
        int f_net = open(p_net, O_RDONLY);
        int f_pid = open(p_pid, O_RDONLY);
        int f_mnt = open(p_mnt, O_RDONLY);
        if (f_mnt < 0 || f_pid < 0) _exit(126);

        if (f_ipc >= 0) { setns(f_ipc, CLONE_NEWIPC); close(f_ipc); }
        if (f_uts >= 0) { setns(f_uts, CLONE_NEWUTS); close(f_uts); }
        if (f_net >= 0) { setns(f_net, CLONE_NEWNET); close(f_net); }
        if (setns(f_pid, CLONE_NEWPID) != 0) _exit(126);
        close(f_pid);
        if (setns(f_mnt, CLONE_NEWNS) != 0) _exit(126);
        close(f_mnt);

        pid_t gc = fork();
        if (gc < 0) _exit(126);
        if (gc == 0) {
            int dn = open("/dev/null", O_RDONLY);
            if (dn >= 0) { dup2(dn, 0); if (dn > 2) close(dn); }
            dup2(out_p[1], 1);
            dup2(err_p[1], 2);
            close(out_p[1]); close(err_p[1]);
            for (int fd = 3; fd < 256; fd++) close(fd);

            const char *wd = (workdir && workdir[0]) ? (const char *)workdir : "/";
            if (chdir(wd) != 0) { int _cd = chdir("/"); (void)_cd; }

            // Combine base_env + caller env_nul
            uint8_t comb_env[49152];
            int64_t comb_len = 0;
            if (base_env_len > 0 && base_env_len < 32768) {
                memcpy(comb_env, base_env, (size_t)base_env_len);
                comb_len = base_env_len;
                if (comb_env[comb_len - 1] != 0) comb_env[comb_len++] = 0;
            }
            if (env_nul && env_len > 0 && comb_len + env_len < (int64_t)sizeof(comb_env)) {
                memcpy(comb_env + comb_len, env_nul, (size_t)env_len);
                comb_len += env_len;
            }
            char **argv_v = krun_split_nul(argv_nul, argv_len, NULL);
            char **env_v = (comb_len > 0) ? krun_split_nul(comb_env, comb_len, NULL) : NULL;
            if (!argv_v || !argv_v[0]) _exit(127);

            char resolved[1024];
            krun_resolve_exec_path(argv_v[0], env_v, resolved, sizeof(resolved));

            if (uid > 0 || gid > 0) {
                if (setgroups(0, NULL) != 0) _exit(126);
                if (gid >= 0 && setgid((gid_t)gid) != 0) _exit(126);
                if (uid >= 0 && setuid((uid_t)uid) != 0) _exit(126);
            }
            krun_drop_caps_and_seccomp(1);

            if (env_v) execve(resolved, argv_v, env_v);
            else { char *def_env[] = { "PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin", NULL }; execve(resolved, argv_v, def_env); }
            _exit(127);
        }
        close(out_p[1]); close(err_p[1]);
        int st = 0;
        waitpid(gc, &st, 0);
        if (WIFEXITED(st)) _exit(WEXITSTATUS(st));
        if (WIFSIGNALED(st)) _exit(128 + WTERMSIG(st));
        _exit(1);
    }

    close(out_p[1]); close(err_p[1]);
    krun_set_nb_cloexec(out_p[0]);
    krun_set_nb_cloexec(err_p[0]);

    struct timespec t0;
    clock_gettime(CLOCK_MONOTONIC, &t0);
    int64_t deadline_ms = (timeout_ms > 0) ? ((int64_t)t0.tv_sec * 1000 + t0.tv_nsec / 1000000 + timeout_ms) : 0;
    int o_open = 1, e_open = 1, done = 0, st = 0;
    int64_t ol = 0, el = 0;
    uint8_t tmp[4096];
    while (o_open || e_open || !done) {
        if (deadline_ms > 0) {
            struct timespec tn;
            clock_gettime(CLOCK_MONOTONIC, &tn);
            int64_t now_ms = (int64_t)tn.tv_sec * 1000 + tn.tv_nsec / 1000000;
            if (now_ms >= deadline_ms) {
                kill(helper, SIGKILL);
                waitpid(helper, &st, 0);
                if (o_open) close(out_p[0]);
                if (e_open) close(err_p[0]);
                if (out_len) *out_len = ol;
                if (err_len) *err_len = el;
                if (exit_code_out) *exit_code_out = 124;
                return 0;
            }
        }
        struct pollfd pfds[2];
        int n = 0, oi = -1, ei = -1;
        if (o_open) { oi = n; pfds[n].fd = out_p[0]; pfds[n].events = POLLIN; pfds[n].revents = 0; n++; }
        if (e_open) { ei = n; pfds[n].fd = err_p[0]; pfds[n].events = POLLIN; pfds[n].revents = 0; n++; }
        if (n > 0) {
            int pr = poll(pfds, (nfds_t)n, 50);
            if (pr > 0) {
                if (oi >= 0 && (pfds[oi].revents & (POLLIN | POLLHUP | POLLERR))) {
                    ssize_t r = read(out_p[0], tmp, sizeof(tmp));
                    if (r > 0) {
                        int64_t cp = (ol + r <= out_cap) ? r : (out_cap - ol);
                        if (cp > 0 && out_buf) { memcpy(out_buf + ol, tmp, (size_t)cp); ol += cp; }
                    } else if (r == 0 || (errno != EAGAIN && errno != EWOULDBLOCK)) {
                        o_open = 0; close(out_p[0]);
                    }
                }
                if (ei >= 0 && (pfds[ei].revents & (POLLIN | POLLHUP | POLLERR))) {
                    ssize_t r = read(err_p[0], tmp, sizeof(tmp));
                    if (r > 0) {
                        int64_t cp = (el + r <= err_cap) ? r : (err_cap - el);
                        if (cp > 0 && err_buf) { memcpy(err_buf + el, tmp, (size_t)cp); el += cp; }
                    } else if (r == 0 || (errno != EAGAIN && errno != EWOULDBLOCK)) {
                        e_open = 0; close(err_p[0]);
                    }
                }
            }
        } else {
            usleep(10000);
        }
        if (!done) {
            pid_t wr = waitpid(helper, &st, WNOHANG);
            if (wr == helper) done = 1;
            else if (wr < 0) done = 1;
        }
    }
    if (out_len) *out_len = ol;
    if (err_len) *err_len = el;
    if (exit_code_out) {
        if (WIFEXITED(st)) *exit_code_out = WEXITSTATUS(st);
        else if (WIFSIGNALED(st)) *exit_code_out = 128 + WTERMSIG(st);
        else *exit_code_out = 1;
    }
    return 0;
}

int32_t krun_linux_reopen_log(int32_t mon_pid) {
    if (mon_pid <= 0) return -EINVAL;
    return (kill((pid_t)mon_pid, SIGUSR1) == 0) ? 0 : -errno;
}

int32_t krun_linux_cgroup_stats(const uint8_t *cg_dir, int64_t *cpu_usec_out,
                                int64_t *mem_cur_out, int64_t *mem_peak_out, int64_t *oom_kills_out) {
    if (cpu_usec_out) *cpu_usec_out = 0;
    if (mem_cur_out) *mem_cur_out = 0;
    if (mem_peak_out) *mem_peak_out = 0;
    if (oom_kills_out) *oom_kills_out = 0;
    if (!cg_dir || !cg_dir[0]) return -EINVAL;
    char p[1024];
    snprintf(p, sizeof(p), "%s/cpu.stat", (const char *)cg_dir);
    if (cpu_usec_out) *cpu_usec_out = krun_read_cg_key_i64(p, "usage_usec");
    snprintf(p, sizeof(p), "%s/memory.current", (const char *)cg_dir);
    if (mem_cur_out) *mem_cur_out = krun_read_cg_key_i64(p, NULL);
    snprintf(p, sizeof(p), "%s/memory.peak", (const char *)cg_dir);
    if (mem_peak_out) *mem_peak_out = krun_read_cg_key_i64(p, NULL);
    snprintf(p, sizeof(p), "%s/memory.events", (const char *)cg_dir);
    if (oom_kills_out) *oom_kills_out = krun_read_cg_key_i64(p, "oom_kill");
    return 0;
}

int32_t krun_linux_container_exec_pty(
    int32_t target_pid, const uint8_t *workdir, int32_t uid, int32_t gid,
    const uint8_t *argv_nul, int64_t argv_len,
    const uint8_t *env_nul, int64_t env_len,
    int32_t *master_fd_out, int32_t *child_pid_out)
{
    if (target_pid <= 0 || !argv_nul || argv_len <= 0 || !master_fd_out) return -EINVAL;
    *master_fd_out = -1;
    if (child_pid_out) *child_pid_out = -1;
    int mfd = posix_openpt(O_RDWR | O_NOCTTY);
    if (mfd < 0) return -errno;
    if (grantpt(mfd) != 0 || unlockpt(mfd) != 0) { int e = errno; close(mfd); return -e; }
    char sname[128];
    if (ptsname_r(mfd, sname, sizeof(sname)) != 0) { int e = errno; close(mfd); return -e; }

    /* Snapshot target container environ before entering namespaces */
    uint8_t base_env[32768];
    int64_t base_env_len = 0;
    {
        char ep[128];
        snprintf(ep, sizeof(ep), "/proc/%d/environ", (int)target_pid);
        int efd = open(ep, O_RDONLY);
        if (efd >= 0) {
            ssize_t r = read(efd, base_env, sizeof(base_env) - 1);
            if (r > 0) base_env_len = r;
            close(efd);
        }
    }
    int sfd = open(sname, O_RDWR | O_NOCTTY);
    if (sfd < 0) { int e = errno; close(mfd); return -e; }

    pid_t p = fork();
    if (p < 0) { int e = errno; close(mfd); close(sfd); return -e; }
    if (p == 0) {
        close(mfd);
        const char *ns_names[5] = { "ipc", "uts", "net", "pid", "mnt" };
        int ns_flags[5] = { CLONE_NEWIPC, CLONE_NEWUTS, CLONE_NEWNET, CLONE_NEWPID, CLONE_NEWNS };
        int fds[5] = { -1, -1, -1, -1, -1 };
        char nsp[128];
        for (int i = 0; i < 5; i++) {
            snprintf(nsp, sizeof(nsp), "/proc/%d/ns/%s", (int)target_pid, ns_names[i]);
            fds[i] = open(nsp, O_RDONLY);
        }
        for (int i = 0; i < 5; i++) {
            if (fds[i] >= 0) { if (setns(fds[i], ns_flags[i]) != 0) _exit(126); close(fds[i]); }
        }
        pid_t inner = fork();
        if (inner < 0) _exit(126);
        if (inner > 0) {
            close(sfd);
            int st = 0;
            waitpid(inner, &st, 0);
            if (WIFEXITED(st)) _exit(WEXITSTATUS(st));
            if (WIFSIGNALED(st)) _exit(128 + WTERMSIG(st));
            _exit(1);
        }
        setsid();
        (void)ioctl(sfd, TIOCSCTTY, 0);
        dup2(sfd, 0); dup2(sfd, 1); dup2(sfd, 2);
        if (sfd > 2) close(sfd);
        for (int fd = 3; fd < 256; fd++) close(fd);
        const char *wd = (workdir && workdir[0]) ? (const char *)workdir : "/";
        if (chdir(wd) != 0) { int _cd = chdir("/"); (void)_cd; }
        uint8_t comb_env[49152];
        int64_t comb_len = 0;
        if (base_env_len > 0 && base_env_len < 32768) {
            memcpy(comb_env, base_env, (size_t)base_env_len);
            comb_len = base_env_len;
            if (comb_env[comb_len - 1] != 0) comb_env[comb_len++] = 0;
        }
        if (env_nul && env_len > 0 && comb_len + env_len < (int64_t)sizeof(comb_env)) {
            memcpy(comb_env + comb_len, env_nul, (size_t)env_len);
            comb_len += env_len;
        }
        char **argv_v = krun_split_nul(argv_nul, argv_len, NULL);
        char **env_v = (comb_len > 0) ? krun_split_nul(comb_env, comb_len, NULL) : NULL;
        if (!argv_v || !argv_v[0]) _exit(127);
        char resolved[1024];
        krun_resolve_exec_path(argv_v[0], env_v, resolved, sizeof(resolved));
        if (uid > 0 || gid > 0) {
            if (setgroups(0, NULL) != 0) _exit(126);
            if (gid >= 0 && setgid((gid_t)gid) != 0) _exit(126);
            if (uid >= 0 && setuid((uid_t)uid) != 0) _exit(126);
        }
        krun_drop_caps_and_seccomp(1);
        if (env_v) execve(resolved, argv_v, env_v);
        else { char *def_env[] = { "PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin", "TERM=xterm", NULL }; execve(resolved, argv_v, def_env); }
        _exit(127);
    }
    close(sfd);
    krun_set_nb_cloexec(mfd);
    *master_fd_out = mfd;
    if (child_pid_out) *child_pid_out = (int32_t)p;
    return 0;
}
#else
int32_t krun_linux_mount_overlay(const uint8_t *l, const uint8_t *u, const uint8_t *w, const uint8_t *m) { (void)l;(void)u;(void)w;(void)m; return -ENOSYS; }
int32_t krun_linux_umount(const uint8_t *t) { (void)t; return -ENOSYS; }
int32_t krun_linux_netns_create(const uint8_t *p) { (void)p; return -ENOSYS; }
int32_t krun_linux_netns_remove(const uint8_t *p) { (void)p; return -ENOSYS; }
int32_t krun_linux_container_spawn(const uint8_t *a, const uint8_t *b, const uint8_t *c, const uint8_t *d, const uint8_t *e, int32_t f, int32_t g, const uint8_t *h, int64_t i, const uint8_t *j, int64_t k, const uint8_t *l, int64_t m, const uint8_t *n, int64_t o, const uint8_t *p, const uint8_t *q, const uint8_t *r, int64_t s, int64_t t, int64_t u1, int64_t u2, int64_t u3, int32_t u, int32_t *v) {
    (void)a;(void)b;(void)c;(void)d;(void)e;(void)f;(void)g;(void)h;(void)i;(void)j;(void)k;(void)l;(void)m;(void)n;(void)o;(void)p;(void)q;(void)r;(void)s;(void)t;(void)u1;(void)u2;(void)u3;(void)u;(void)v; return -ENOSYS;
}
int32_t krun_linux_container_stop(int32_t a, int32_t b, const uint8_t *c, int32_t d) { (void)a;(void)b;(void)c;(void)d; return -ENOSYS; }
int32_t krun_linux_container_exec(int32_t a, const uint8_t *b, int32_t c, int32_t d, const uint8_t *e, int64_t f, const uint8_t *g, int64_t h, int32_t i, uint8_t *j, int64_t k, int64_t *l, uint8_t *m, int64_t n, int64_t *o, int32_t *p) {
    (void)a;(void)b;(void)c;(void)d;(void)e;(void)f;(void)g;(void)h;(void)i;(void)j;(void)k;(void)l;(void)m;(void)n;(void)o;(void)p; return -ENOSYS;
}
int32_t krun_linux_reopen_log(int32_t a) { (void)a; return -ENOSYS; }
int32_t krun_linux_cgroup_stats(const uint8_t *a, int64_t *b, int64_t *c, int64_t *d, int64_t *e) {
    (void)a; if (b) *b = 0; if (c) *c = 0; if (d) *d = 0; if (e) *e = 0; return -ENOSYS;
}
int32_t krun_linux_container_exec_pty(int32_t a, const uint8_t *b, int32_t c, int32_t d, const uint8_t *e, int64_t f, const uint8_t *g, int64_t h, int32_t *i, int32_t *j) {
    (void)a;(void)b;(void)c;(void)d;(void)e;(void)f;(void)g;(void)h; if (i) *i = -1; if (j) *j = -1; return -ENOSYS;
}
#endif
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
typedef uint32_t (__stdcall *krun_tbp_fn)(uint32_t);
static void ensure_binary_stdio(void) {
    if (!g_bin_init) {
        _setmode(0, _O_BINARY);
        _setmode(1, _O_BINARY);
        HMODULE hm = LoadLibraryA("winmm.dll");
        if (hm) {
            krun_tbp_fn fn = (krun_tbp_fn)GetProcAddress(hm, "timeBeginPeriod");
            if (fn) fn(1);
        }
        g_bin_init = 1;
    }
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
int32_t krun_posix_unlink(const uint8_t *path) { return _unlink((const char *)path); }
int32_t krun_posix_rename(const uint8_t *o, const uint8_t *n) { return rename((const char *)o, (const char *)n); }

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
    if (fds[0].fd == 0) {
        ensure_binary_stdio();
        HANDLE h = GetStdHandle(STD_INPUT_HANDLE);
        if (h == INVALID_HANDLE_VALUE || !h) return -1;
        DWORD ftype = GetFileType(h);
        if (ftype == FILE_TYPE_PIPE) {
            if (timeout_ms < 0) {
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
                if (waited >= timeout_ms) return 0;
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

static void wbuf_push(wchar_t **buf, size_t *len, size_t *cap, wchar_t c) {
    if (*len + 2 >= *cap) {
        *cap = (*cap == 0) ? 256 : (*cap * 2);
        *buf = (wchar_t *)realloc(*buf, (*cap) * sizeof(wchar_t));
    }
    (*buf)[(*len)++] = c;
    (*buf)[*len] = 0;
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

static wchar_t *build_wenv(const uint8_t *env_nul, int64_t env_len) {
    if (!env_nul || env_len <= 0) return NULL;
    wchar_t *blk = NULL;
    size_t len = 0, cap = 0;
    for (int64_t off = 0; off < env_len; ) {
        int64_t end = off;
        while (end < env_len && env_nul[end] != 0) end++;
        if (end > off) {
            int wl = MultiByteToWideChar(CP_UTF8, 0, (const char *)(env_nul + off), (int)(end - off), NULL, 0);
            wchar_t *w = (wchar_t *)malloc(((size_t)wl + 1) * sizeof(wchar_t));
            if (w) {
                MultiByteToWideChar(CP_UTF8, 0, (const char *)(env_nul + off), (int)(end - off), w, wl);
                for (int i = 0; i < wl; i++) wbuf_push(&blk, &len, &cap, w[i]);
                wbuf_push(&blk, &len, &cap, 0);
                free(w);
            }
        }
        off = end + 1;
    }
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
        wchar_t tdir[MAX_PATH], tfile[MAX_PATH];
        GetTempPathW(MAX_PATH, tdir);
        GetTempFileNameW(tdir, L"kri", 0, tfile);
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
    (void)target; (void)linkpath;
    return -1;
}
int32_t krun_link_path(const uint8_t *t, const uint8_t *l) { (void)t;(void)l; return -1; }
int32_t krun_lchown_path(const uint8_t *p, uint32_t u, uint32_t g) { (void)p;(void)u;(void)g; return 0; }
int64_t krun_file_size_bytes(const uint8_t *path) {
    wchar_t wp[1024];
    int wl = MultiByteToWideChar(CP_UTF8, 0, (const char *)path, -1, wp, 1024);
    if (wl <= 0) return 0;
    WIN32_FILE_ATTRIBUTE_DATA fad;
    if (!GetFileAttributesExW(wp, GetFileExInfoStandard, &fad)) return 0;
    return ((int64_t)fad.nFileSizeHigh << 32) | (int64_t)fad.nFileSizeLow;
}
int32_t krun_timestamp_rfc3339_ns(uint8_t *out, int64_t cap) {
    if (!out || cap < 32) return -1;
    SYSTEMTIME st; GetSystemTime(&st);
    int n = snprintf((char *)out, (size_t)cap, "%04d-%02d-%02dT%02d:%02d:%02d.%03d000000Z",
                     st.wYear, st.wMonth, st.wDay, st.wHour, st.wMinute, st.wSecond, st.wMilliseconds);
    return (n > 0 && n < cap) ? n : -1;
}
int32_t krun_socket_set_timeouts(int32_t fd, int32_t r, int32_t s) { (void)fd;(void)r;(void)s; return 0; }
int64_t krun_tcp_proxy_start(const uint8_t *a, int32_t b, const uint8_t *c, int32_t d) { (void)a;(void)b;(void)c;(void)d; return -38; }
int32_t krun_tcp_proxy_stop(int64_t h) { (void)h; return 0; }
int64_t krun_udp_proxy_start(const uint8_t *a, int32_t b, const uint8_t *c, int32_t d) { (void)a;(void)b;(void)c;(void)d; return -38; }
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
int32_t krun_pty_set_winsize(int32_t a, int32_t b, int32_t c) { (void)a;(void)b;(void)c; return -38; }
int32_t krun_linux_mount_overlay(const uint8_t *l, const uint8_t *u, const uint8_t *w, const uint8_t *m) { (void)l;(void)u;(void)w;(void)m; return -38; }
int32_t krun_linux_umount(const uint8_t *t) { (void)t; return -38; }
int32_t krun_linux_netns_create(const uint8_t *p) { (void)p; return -38; }
int32_t krun_linux_netns_remove(const uint8_t *p) { (void)p; return -38; }
int32_t krun_linux_container_spawn(const uint8_t *a, const uint8_t *b, const uint8_t *c, const uint8_t *d, const uint8_t *e, int32_t f, int32_t g, const uint8_t *h, int64_t i, const uint8_t *j, int64_t k, const uint8_t *l, int64_t m, const uint8_t *n, int64_t o, const uint8_t *p, const uint8_t *q, const uint8_t *r, int64_t s, int64_t t, int64_t u1, int64_t u2, int64_t u3, int32_t u, int32_t *v) {
    (void)a;(void)b;(void)c;(void)d;(void)e;(void)f;(void)g;(void)h;(void)i;(void)j;(void)k;(void)l;(void)m;(void)n;(void)o;(void)p;(void)q;(void)r;(void)s;(void)t;(void)u1;(void)u2;(void)u3;(void)u;(void)v; return -38;
}
int32_t krun_linux_container_stop(int32_t a, int32_t b, const uint8_t *c, int32_t d) { (void)a;(void)b;(void)c;(void)d; return -38; }
int32_t krun_linux_container_exec(int32_t a, const uint8_t *b, int32_t c, int32_t d, const uint8_t *e, int64_t f, const uint8_t *g, int64_t h, int32_t i, uint8_t *j, int64_t k, int64_t *l, uint8_t *m, int64_t n, int64_t *o, int32_t *p) {
    (void)a;(void)b;(void)c;(void)d;(void)e;(void)f;(void)g;(void)h;(void)i;(void)j;(void)k;(void)l;(void)m;(void)n;(void)o;(void)p; return -38;
}
int32_t krun_linux_reopen_log(int32_t a) { (void)a; return -38; }
int32_t krun_linux_cgroup_stats(const uint8_t *a, int64_t *b, int64_t *c, int64_t *d, int64_t *e) {
    (void)a; if(b)*b=0; if(c)*c=0; if(d)*d=0; if(e)*e=0; return -38;
}
int32_t krun_linux_container_exec_pty(int32_t a, const uint8_t *b, int32_t c, int32_t d, const uint8_t *e, int64_t f, const uint8_t *g, int64_t h, int32_t *i, int32_t *j) {
    (void)a;(void)b;(void)c;(void)d;(void)e;(void)f;(void)g;(void)h; if(i)*i=-1; if(j)*j=-1; return -38;
}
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
