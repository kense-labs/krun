#if defined(__linux__) && !defined(_GNU_SOURCE)
#define _GNU_SOURCE
#endif
#include <assert.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

/* Include the generated Unix C FFI shim directly under ASan + UBSan! */
#include "posix-abi.c"

int main(void) {
    /* 1. Stress krun_split_nul with edge cases (empty, multi-NUL, long strings, missing trailing NUL) */
    int cnt = -1;
    const uint8_t empty_buf[1] = {0};
    char **v0 = krun_split_nul(empty_buf, 0, &cnt);
    assert(v0 != NULL && cnt == 0 && v0[0] == NULL);
    krun_free_vec(v0);

    const uint8_t multi[] = "alpha\0\0beta\0gamma";
    char **v1 = krun_split_nul(multi, (int64_t)(sizeof(multi) - 1), &cnt);
    assert(v1 != NULL && cnt == 3);
    assert(strcmp(v1[0], "alpha") == 0 && strcmp(v1[1], "beta") == 0 && strcmp(v1[2], "gamma") == 0 && v1[3] == NULL);
    krun_free_vec(v1);

#if defined(__APPLE__)
    /* 2. Stress Seatbelt path escaper against quotes, backslashes, control chars, and fail-closed saturation */
    char sb[64];
    size_t sblen = 0;
    sb[0] = 0;
    assert(krun_sb_append_rw_subpath(sb, sizeof(sb), &sblen, "/tmp/dir\"with\\quotes") == 0);
    assert(sblen < sizeof(sb) && sb[sblen] == 0);
    assert(strstr(sb, "(allow file-write*") != NULL);
    /* Control character in path must fail closed */
    char sb_bad[64];
    size_t sb_bad_len = 0;
    sb_bad[0] = 0;
    assert(krun_sb_append_rw_subpath(sb_bad, sizeof(sb_bad), &sb_bad_len, "/tmp/bad\npath") == -1);
    /* Saturation must fail closed rather than silently dropping trailing (deny network*) */
    assert(krun_sb_append(sb, sizeof(sb), &sblen, "(deny network*)(deny file-write*)(extra-padding-to-overflow)") == -1);
#endif
    /* 2b. krun_copy_file_cow must reject FIFOs immediately without blocking */
    {
        char fifo_path[128], dst_path[128];
        snprintf(fifo_path, sizeof(fifo_path), "/tmp/krun-asan-fifo-%d", (int)getpid());
        snprintf(dst_path, sizeof(dst_path), "/tmp/krun-asan-dst-%d", (int)getpid());
        unlink(fifo_path);
        unlink(dst_path);
        assert(mkfifo(fifo_path, 0600) == 0);
        assert(krun_copy_file_cow((const uint8_t *)fifo_path, (const uint8_t *)dst_path, 0600) == -1);
        unlink(fifo_path);
        unlink(dst_path);
    }

    /* 3. Stress slot allocation, job_spawn, wait4 kernel metrics, and clean teardown */
    const uint8_t argv_ok[] = "/bin/echo\0ASAN_JOB_OK\0";
    const uint8_t rw_ok[] = "/tmp\0";
    int64_t jid = krun_job_spawn(argv_ok, (int64_t)(sizeof(argv_ok) - 1),
                                 (const uint8_t *)"/tmp", 4,
                                 NULL, 0,
                                 (const uint8_t *)"IN", 2,
                                 0, 0, 0, 0, 1,
                                 rw_ok, (int64_t)(sizeof(rw_ok) - 1));
    assert(jid > 0);
    int32_t code = -1;
    uint8_t out[128];
    int64_t got_total = 0;
    for (int i = 0; i < 500; i++) {
        int64_t n = krun_proc_read_out(jid, out, sizeof(out));
        if (n > 0) got_total += n;
        if (krun_proc_poll_exit(jid, &code) != 0) break;
        usleep(2000);
    }
    assert(code == 0);
    while (krun_proc_read_out(jid, out, sizeof(out)) > 0) got_total += 1;
    assert(got_total > 0);
    int64_t cpu_ms = -1, peak_rss = -1, pids_peak = -1;
    int32_t sigkill = -1;
    assert(krun_proc_metrics(jid, &cpu_ms, &peak_rss, &pids_peak, &sigkill) == 0);
    assert(cpu_ms >= 0 && peak_rss >= 0 && pids_peak >= 1 && sigkill == 0);
    krun_proc_close(jid);

    /* 4. Stress sandboxed pipe session spawn & teardown */
    int64_t sid = krun_pty_spawn(argv_ok, (int64_t)(sizeof(argv_ok) - 1),
                                 (const uint8_t *)"/tmp", 4,
                                 NULL, 0,
                                 0, 80, 24,
                                 0, 1,
                                 rw_ok, (int64_t)(sizeof(rw_ok) - 1));
    assert(sid > 0);
    code = -1;
    for (int i = 0; i < 500; i++) {
        krun_proc_read_out(sid, out, sizeof(out));
        if (krun_proc_poll_exit(sid, &code) != 0) break;
        usleep(2000);
    }
    assert(code == 0);
    krun_proc_close(sid);

    /* 5. Out-of-bounds slot IDs must fail safely */
    assert(krun_proc_metrics(0, &cpu_ms, &peak_rss, &pids_peak, &sigkill) == -1);
    assert(krun_proc_metrics(KRUN_MAX_SLOTS + 1, &cpu_ms, &peak_rss, &pids_peak, &sigkill) == -1);

    /* 6. Exercise broker lifecycle init, process-group RSS query, and clean reaper close */
    assert(krun_broker_lifecycle_init() == 0);
    assert(krun_broker_stopping() == 0);
    int64_t jid2 = krun_job_spawn(argv_ok, (int64_t)(sizeof(argv_ok) - 1),
                                  (const uint8_t *)"/tmp", 4,
                                  NULL, 0, NULL, 0,
                                  0, 0, 0, 0, 1,
                                  rw_ok, (int64_t)(sizeof(rw_ok) - 1));
    assert(jid2 > 0);
    int64_t rss_sample = krun_proc_rss_bytes(jid2);
    assert(rss_sample >= 0);
    code = -1;
    for (int i = 0; i < 500; i++) {
        krun_proc_read_out(jid2, out, sizeof(out));
        if (krun_proc_poll_exit(jid2, &code) != 0) break;
        usleep(2000);
    }
    assert(code == 0);
    krun_proc_close(jid2);
    krun_broker_lifecycle_close();

    printf("ABI_FFI_ASAN_UBSAN_PASSED\n");
    return 0;
}
