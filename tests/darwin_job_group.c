// Force both orderings of the Darwin parent/child job-group handshake.
#include <unistd.h>
#include <errno.h>
#include <stdio.h>

enum { NORMAL, PARENT_FIRST, DENIED };
static int scenario;
static int group_request(pid_t pid, pid_t pgid) {
    if (scenario == NORMAL) return setpgid(pid, pgid);
    if (scenario == PARENT_FIRST) {
        if (pid) return setpgid(pid, pgid);
        // The parent may already have installed the correct group. macOS
        // can report EPERM on a concurrent duplicate request.
        if (getpgrp() != getpid() && setpgid(0, 0) && getpgrp() != getpid()) _exit(99);
    }
    errno = EPERM;
    return -1;
}
#define setpgid group_request
#include "posix-abi.c"
#undef setpgid

int main(int argc, char **argv) {
    if (argc == 2 && !strcmp(argv[1], "child")) return getpgrp() == getpid() ? 42 : 98;
    char args[4096];
    int n = snprintf(args, sizeof(args), "%s%cchild", argv[0], 0);
    if (n < 0 || n >= sizeof(args)) return 1;
    int rounds = argc == 2 ? atoi(argv[1]) : 1;
    for (int i = 0; i < rounds + 2; i++) {
        scenario = i < rounds ? NORMAL : i - rounds + 1;
        int64_t job = krun_job_spawn((uint8_t *)args, n+1, NULL,0,NULL,0,NULL,0,0,0,0,-1,0,NULL,0);
        if (job <= 0) return 2;
        int code = -1;
        for (int k = 0; k < 5000 && !krun_proc_poll_exit(job, &code); k++) usleep(500);
        uint8_t reason[128] = {0};
        krun_proc_read_err(job, reason, sizeof(reason)-1);
        krun_proc_close(job);
        if (scenario == DENIED && strcmp((char *)reason, "krun: setpgid errno 1\n")) {
            fprintf(stderr, "missing launch diagnostic: %s", reason);
            return 4;
        }
        if (code != (scenario == DENIED ? 126 : 42)) {
            fprintf(stderr, "round %d scenario %d exit %d\n", i, scenario, code);
            return 3;
        }
    }
    printf("PASS Darwin job groups, %d normal launches, concurrent assignment and denied assignment\n", rounds);
}
