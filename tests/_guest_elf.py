"""Shared static-PIE Linux ELF compiler & multi-command guest tool for cross-OS knix E2E tests."""
from __future__ import annotations

import os
import platform
import shutil
import subprocess
import sys
from pathlib import Path

GUEST_TOOL_C = r"""
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>

static int write_all(int fd, const void *buf, size_t n) {
    const unsigned char *p = (const unsigned char *)buf;
    while (n > 0) {
        ssize_t w = write(fd, p, n);
        if (w <= 0) {
            if (w < 0 && errno == EINTR) continue;
            return -1;
        }
        p += (size_t)w;
        n -= (size_t)w;
    }
    return 0;
}

static int write_str(int fd, const char *s) {
    return write_all(fd, s, strlen(s));
}

static void write_u64_line(int fd, uint64_t v) {
    char buf[32];
    int i = 31;
    buf[i--] = '\n';
    if (v == 0) {
        buf[i--] = '0';
    } else {
        while (v > 0) { buf[i--] = (char)('0' + (v % 10)); v /= 10; }
    }
    (void)write_all(fd, buf + i + 1, (size_t)(31 - i));
}

static int read_exact(int fd, void *buf, size_t n) {
    unsigned char *p = (unsigned char *)buf;
    while (n > 0) {
        ssize_t r = read(fd, p, n);
        if (r <= 0) {
            if (r < 0 && errno == EINTR) continue;
            return -1;
        }
        p += (size_t)r;
        n -= (size_t)r;
    }
    return 0;
}

int main(int argc, char **argv) {
    if (argc < 2) {
        puts("GUEST_OK");
        return 0;
    }
    const char *cmd = argv[1];
    if (strcmp(cmd, "true") == 0) return 0;
    if (strcmp(cmd, "false") == 0) return 1;
    if (strcmp(cmd, "echo") == 0) {
        for (int i = 2; i < argc; i++) {
            if (i > 2) (void)write_all(1, " ", 1);
            (void)write_str(1, argv[i]);
        }
        (void)write_all(1, "\n", 1);
        return 0;
    }
    if (strcmp(cmd, "stderr") == 0) {
        if (argc > 2) {
            (void)write_str(2, argv[2]);
            (void)write_all(2, "\n", 1);
        }
        return 0;
    }
    if (strcmp(cmd, "cat") == 0) {
        unsigned char buf[16384];
        for (;;) {
            ssize_t r = read(0, buf, sizeof(buf));
            if (r < 0) {
                if (errno == EINTR) continue;
                return 2;
            }
            if (r == 0) break;
            if (write_all(1, buf, (size_t)r) != 0) return 3;
        }
        return 0;
    }
    if (strcmp(cmd, "read") == 0 && argc > 2) {
        int fd = open(argv[2], O_RDONLY);
        if (fd < 0) return 2;
        unsigned char buf[4096];
        for (;;) {
            ssize_t r = read(fd, buf, sizeof(buf));
            if (r <= 0) break;
            if (write_all(1, buf, (size_t)r) != 0) { close(fd); return 3; }
        }
        close(fd);
        return 0;
    }
    if (strcmp(cmd, "write") == 0 && argc > 3) {
        int fd = open(argv[2], O_WRONLY | O_CREAT | O_TRUNC, 0644);
        if (fd < 0) return 2;
        int rc = write_all(fd, argv[3], strlen(argv[3]));
        fsync(fd);
        close(fd);
        return rc == 0 ? 0 : 3;
    }
    if (strcmp(cmd, "append") == 0 && argc > 3) {
        int fd = open(argv[2], O_WRONLY | O_CREAT | O_APPEND, 0644);
        if (fd < 0) return 2;
        int rc = write_all(fd, argv[3], strlen(argv[3]));
        if (rc == 0) rc = write_all(fd, "\n", 1);
        fsync(fd);
        close(fd);
        return rc == 0 ? 0 : 3;
    }
    if (strcmp(cmd, "pwd") == 0) {
        char buf[1024];
        if (!getcwd(buf, sizeof(buf))) return 2;
        (void)write_str(1, buf);
        (void)write_all(1, "\n", 1);
        return 0;
    }
    if (strcmp(cmd, "env") == 0 && argc > 2) {
        for (int i = 2; i < argc; i++) {
            const char *v = getenv(argv[i]);
            (void)write_str(1, argv[i]);
            (void)write_all(1, "=", 1);
            if (v) (void)write_str(1, v);
            (void)write_all(1, "\n", 1);
        }
        return 0;
    }
    if (strcmp(cmd, "sleep") == 0 && argc > 2) {
        long ms = strtol(argv[2], NULL, 10);
        if (ms > 0) usleep((useconds_t)(ms * 1000L));
        return 0;
    }
    if (strcmp(cmd, "spam") == 0 && argc > 2) {
        long total = strtol(argv[2], NULL, 10);
        int hold = (argc > 3) ? atoi(argv[3]) : 10;
        char chunk[4096];
        memset(chunk, 'Z', sizeof(chunk));
        while (total > 0) {
            size_t n = (size_t)(total > (long)sizeof(chunk) ? (long)sizeof(chunk) : total);
            if (write_all(1, chunk, n) != 0) break;
            total -= (long)n;
        }
        if (hold > 0) sleep((unsigned int)hold);
        return 0;
    }
    if (strcmp(cmd, "compute") == 0) {
        volatile uint64_t s = 0;
        for (uint64_t i = 0; i < 40000; i++) s += i * i;
        write_u64_line(1, s);
        return 0;
    }
    if (strcmp(cmd, "stdin_echo") == 0) {
        (void)write_str(1, "WPTY_UP\n");
        char line[512];
        size_t pos = 0;
        while (pos + 1 < sizeof(line)) {
            char ch = 0;
            ssize_t r = read(0, &ch, 1);
            if (r <= 0) break;
            if (ch == '\n') break;
            if (ch != '\r') line[pos++] = ch;
        }
        line[pos] = 0;
        if (pos == 0) return 2;
        (void)write_str(1, "WGOT:");
        (void)write_all(1, line, pos);
        (void)write_all(1, "\n", 1);
        return 0;
    }
    if (strcmp(cmd, "net_offline") == 0) {
        int fd = socket(AF_INET, SOCK_STREAM, 0);
        if (fd < 0) {
            puts("BLOCKED");
            return 0;
        }
        struct sockaddr_in sa;
        memset(&sa, 0, sizeof(sa));
        sa.sin_family = AF_INET;
        const char *ip = (argc > 2) ? argv[2] : "127.0.0.1";
        int port = (argc > 3) ? atoi(argv[3]) : 9;
        sa.sin_port = htons((uint16_t)port);
        inet_pton(AF_INET, ip, &sa.sin_addr);
        int rc = connect(fd, (struct sockaddr *)&sa, sizeof(sa));
        int err = errno;
        close(fd);
        if (rc != 0 && (err == EACCES || err == EPERM || err == ENETUNREACH || err == ECONNREFUSED || err == EHOSTUNREACH)) {
            puts("BLOCKED");
            return 0;
        }
        printf("LEAK rc=%d errno=%d\n", rc, err);
        return 1;
    }
    if ((strcmp(cmd, "http_tag") == 0 || strcmp(cmd, "http_4m") == 0) && argc > 2) {
        int port = atoi(argv[2]);
        const char *tag = (argc > 3) ? argv[3] : "OK";
        int is_4m = (strcmp(cmd, "http_4m") == 0);
        int lfd = socket(AF_INET, SOCK_STREAM, 0);
        if (lfd < 0) return 10;
        int one = 1;
        setsockopt(lfd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
        struct sockaddr_in sa;
        memset(&sa, 0, sizeof(sa));
        sa.sin_family = AF_INET;
        sa.sin_port = htons((uint16_t)port);
        sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        if (bind(lfd, (struct sockaddr *)&sa, sizeof(sa)) != 0) { close(lfd); return 11; }
        if (listen(lfd, 32) != 0) { close(lfd); return 12; }
        size_t body_len = is_4m ? (4u * 1024u * 1024u) : strlen(tag);
        char hdr[256];
        int hlen = snprintf(hdr, sizeof(hdr),
            "HTTP/1.1 200 OK\r\nContent-Length: %zu\r\nConnection: close\r\n\r\n", body_len);
        unsigned char *chunk = NULL;
        if (is_4m) {
            chunk = (unsigned char *)malloc(65536);
            if (!chunk) return 13;
            for (size_t i = 0; i < 65536; i += 8) memcpy(chunk + i, "KRUN4MIB", 8);
        }
        for (;;) {
            int cfd = accept(lfd, NULL, NULL);
            if (cfd < 0) {
                if (errno == EINTR) continue;
                break;
            }
            char req[1024];
            ssize_t _r = read(cfd, req, sizeof(req));
            (void)_r;
            if (write_all(cfd, hdr, (size_t)hlen) == 0) {
                if (is_4m) {
                    size_t rem = body_len;
                    while (rem > 0) {
                        size_t n = rem > 65536 ? 65536 : rem;
                        if (write_all(cfd, chunk, n) != 0) break;
                        rem -= n;
                    }
                } else {
                    (void)write_all(cfd, tag, body_len);
                }
            }
            close(cfd);
        }
        free(chunk);
        close(lfd);
        return 0;
    }
    if (strcmp(cmd, "egress") == 0) {
        const char *hp = getenv("HTTP_PROXY");
        if (!hp) return 20;
        const char *p = strstr(hp, "://");
        p = p ? (p + 3) : hp;
        const char *colon = strchr(p, ':');
        if (!colon) return 21;
        char host[64];
        size_t hlen = (size_t)(colon - p);
        if (hlen >= sizeof(host)) return 22;
        memcpy(host, p, hlen);
        host[hlen] = 0;
        int port = atoi(colon + 1);
        int fd = socket(AF_INET, SOCK_STREAM, 0);
        if (fd < 0) return 23;
        struct sockaddr_in sa;
        memset(&sa, 0, sizeof(sa));
        sa.sin_family = AF_INET;
        sa.sin_port = htons((uint16_t)port);
        if (inet_pton(AF_INET, host, &sa.sin_addr) != 1) return 24;
        if (connect(fd, (struct sockaddr *)&sa, sizeof(sa)) != 0) { close(fd); return 25; }
        const char *req = "GET / HTTP/1.0\r\nHost: t\r\n\r\n";
        if (write_all(fd, req, strlen(req)) != 0) { close(fd); return 26; }
        char buf[1024];
        for (;;) {
            ssize_t r = read(fd, buf, sizeof(buf));
            if (r <= 0) break;
            (void)write_all(1, buf, (size_t)r);
        }
        close(fd);
        printf("\nPORT=%d\n", port);
        return 0;
    }
    if (strcmp(cmd, "ssh_audit") == 0 || strcmp(cmd, "ssh_dead") == 0) {
        const char *sp = getenv("SSH_AUTH_SOCK");
        if (!sp || !sp[0]) return 30;
        int fd = socket(AF_UNIX, SOCK_STREAM, 0);
        if (fd < 0) return 31;
        struct sockaddr_un su;
        memset(&su, 0, sizeof(su));
        su.sun_family = AF_UNIX;
        strncpy(su.sun_path, sp, sizeof(su.sun_path) - 1);
        if (connect(fd, (struct sockaddr *)&su, sizeof(su)) != 0) { close(fd); return 32; }
        unsigned char req1[5] = {0, 0, 0, 1, 11};
        if (write_all(fd, req1, 5) != 0) { close(fd); return 33; }
        unsigned char hdr[4];
        if (read_exact(fd, hdr, 4) != 0) { close(fd); return 34; }
        uint32_t ln = ((uint32_t)hdr[0] << 24) | ((uint32_t)hdr[1] << 16) | ((uint32_t)hdr[2] << 8) | hdr[3];
        if (ln == 0 || ln > 65536) { close(fd); return 35; }
        unsigned char body[256];
        size_t take = ln < sizeof(body) ? ln : sizeof(body);
        if (read_exact(fd, body, take) != 0) { close(fd); return 36; }
        if (strcmp(cmd, "ssh_dead") == 0) {
            close(fd);
            if (ln == 1 && body[0] == 5) { puts("DEAD_AGENT_FAIL_OK"); return 0; }
            return 37;
        }
        if (body[0] != 12) { close(fd); return 38; }
        unsigned char req2[5] = {0, 0, 0, 1, 17};
        if (write_all(fd, req2, 5) != 0) { close(fd); return 39; }
        if (read_exact(fd, hdr, 4) != 0) { close(fd); return 40; }
        ln = ((uint32_t)hdr[0] << 24) | ((uint32_t)hdr[1] << 16) | ((uint32_t)hdr[2] << 8) | hdr[3];
        if (ln != 1 || read_exact(fd, body, 1) != 0 || body[0] != 5) { close(fd); return 41; }
        unsigned char req3[4] = {0x00, 0x0f, 0x42, 0x3f};
        (void)write_all(fd, req3, 4);
        unsigned char tmp[16];
        ssize_t r = read(fd, tmp, sizeof(tmp));
        close(fd);
        if (r != 0) return 42;
        puts("SSH_PROXY_AUDIT_OK");
        return 0;
    }
    return 99;
}
"""


def find_zig() -> str | None:
    if os.path.exists("/opt/homebrew/bin/zig"):
        return "/opt/homebrew/bin/zig"
    return shutil.which("zig")


def linux_guest_arch() -> str:
    m = platform.machine().lower()
    return "aarch64" if m in ("arm64", "aarch64") else "x86_64"


def compile_static_linux_elf(src_path: str | Path, out_path: str | Path, arch: str | None = None) -> str:
    """Compile a C file into a static-PIE Linux ELF via zig cc (preferred) or Linux gcc -static-pie."""
    src_s = str(src_path)
    out_s = str(out_path)
    target_arch = arch or linux_guest_arch()
    zig = find_zig()
    if zig:
        if target_arch == "x86_64":
            cmd = [zig, "cc", "-target", "x86_64-linux-musl", "-mcpu=x86_64", "-static", "-no-pie", "-O1", src_s, "-o", out_s]
        else:
            # Apple Silicon XNU zeroes platform-reserved x18 on thread preemption; reserve x18 across musl + user code.
            cmd = [zig, "cc", "-target", f"{target_arch}-linux-musl", "-mcpu=generic+reserve_x18", "-static", "-fPIE", "-pie", "-O2", src_s, "-o", out_s]
        subprocess.run(cmd, check=True)
    elif sys.platform.startswith("linux"):
        cc = shutil.which("gcc") or shutil.which("cc")
        if not cc:
            raise RuntimeError("neither zig nor gcc/cc found to compile static-PIE Linux ELF")
        subprocess.run([cc, "-static-pie", "-O2", src_s, "-o", out_s], check=True)
    else:
        raise RuntimeError("zig is required on non-Linux hosts to compile static-PIE Linux ELFs (or set --guest-elf / KRUN_TEST_TOOL_ELF)")
    if sys.platform != "win32":
        os.chmod(out_s, 0o755)
    return out_s


def ensure_guest_tool_elf(out_dir: str | Path) -> str:
    """Return path to compiled multi-command static-PIE Linux guest tool ELF."""
    prebuilt = os.environ.get("KRUN_TEST_TOOL_ELF", "").strip()
    if prebuilt and os.path.isfile(prebuilt):
        return prebuilt
    d = Path(out_dir)
    d.mkdir(parents=True, exist_ok=True)
    out = d / "krun_guest_tool.elf"
    if out.is_file():
        return str(out)
    src = d / "krun_guest_tool.c"
    src.write_text(GUEST_TOOL_C, encoding="utf-8")
    return compile_static_linux_elf(src, out)
