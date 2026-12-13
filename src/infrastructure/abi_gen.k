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
#include <sys/ioctl.h>
#include <sys/resource.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#if defined(__APPLE__)
#include <mach/mach.h>
#include <libproc.h>
#include <CommonCrypto/CommonDigest.h>
extern int sandbox_init(const char *profile, uint64_t flags, char **errorbuf);
extern void sandbox_free_error(char *errorbuf);
#elif defined(__linux__)
#include <sys/prctl.h>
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
