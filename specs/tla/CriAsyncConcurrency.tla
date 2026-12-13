---- MODULE CriAsyncConcurrency ----
EXTENDS Naturals, FiniteSets

CONSTANTS IMAGES, CONTAINERS, TOKENS, MAX_WAITERS, MAX_LOG_FILES

VARIABLES
    img_present,     \* [IMAGES -> BOOLEAN]
    pull_in_flight,  \* [IMAGES -> BOOLEAN]
    pull_waiters,    \* [IMAGES -> 0..MAX_WAITERS]
    ctr_state,       \* [CONTAINERS -> {"NONE","CREATED","RUNNING","STOPPING","EXITED"}]
    ctr_img,         \* [CONTAINERS -> IMAGES \cup {"NONE"}]
    log_files,       \* [CONTAINERS -> 0..MAX_LOG_FILES]
    tok_state,       \* [TOKENS -> {"FREE","ISSUED","CONSUMED","EXPIRED"}]
    tok_consumes     \* [TOKENS -> 0..2] (tracks uses per issuance; invariant <= 1)

vars == <<img_present, pull_in_flight, pull_waiters, ctr_state, ctr_img, log_files, tok_state, tok_consumes>>

TypeOK ==
    /\ img_present \in [IMAGES -> BOOLEAN]
    /\ pull_in_flight \in [IMAGES -> BOOLEAN]
    /\ pull_waiters \in [IMAGES -> 0..MAX_WAITERS]
    /\ ctr_state \in [CONTAINERS -> {"NONE", "CREATED", "RUNNING", "STOPPING", "EXITED"}]
    /\ ctr_img \in [CONTAINERS -> IMAGES \cup {"NONE"}]
    /\ log_files \in [CONTAINERS -> 0..MAX_LOG_FILES]
    /\ tok_state \in [TOKENS -> {"FREE", "ISSUED", "CONSUMED", "EXPIRED"}]
    /\ tok_consumes \in [TOKENS -> 0..2]

Init ==
    /\ img_present = [im \in IMAGES |-> FALSE]
    /\ pull_in_flight = [im \in IMAGES |-> FALSE]
    /\ pull_waiters = [im \in IMAGES |-> 0]
    /\ ctr_state = [c \in CONTAINERS |-> "NONE"]
    /\ ctr_img = [c \in CONTAINERS |-> "NONE"]
    /\ log_files = [c \in CONTAINERS |-> 0]
    /\ tok_state = [t \in TOKENS |-> "FREE"]
    /\ tok_consumes = [t \in TOKENS |-> 0]

\* 1. Single-Flight PullImage start
StartPull(im) ==
    /\ ~pull_in_flight[im]
    /\ pull_in_flight' = [pull_in_flight EXCEPT ![im] = TRUE]
    /\ pull_waiters' = [pull_waiters EXCEPT ![im] = 1]
    /\ UNCHANGED <<img_present, ctr_state, ctr_img, log_files, tok_state, tok_consumes>>

\* 2. Concurrent PullImage joins existing single-flight pull (deduplicated)
JoinPull(im) ==
    /\ pull_in_flight[im]
    /\ pull_waiters[im] < MAX_WAITERS
    /\ pull_waiters' = [pull_waiters EXCEPT ![im] = @ + 1]
    /\ UNCHANGED <<img_present, pull_in_flight, ctr_state, ctr_img, log_files, tok_state, tok_consumes>>

\* 3. Async PullImage worker completes and notifies all waiters via eventfd/pipe
FinishPull(im) ==
    /\ pull_in_flight[im]
    /\ img_present' = [img_present EXCEPT ![im] = TRUE]
    /\ pull_in_flight' = [pull_in_flight EXCEPT ![im] = FALSE]
    /\ pull_waiters' = [pull_waiters EXCEPT ![im] = 0]
    /\ UNCHANGED <<ctr_state, ctr_img, log_files, tok_state, tok_consumes>>

\* 4. CreateContainer references a present image
CreateContainer(c, im) ==
    /\ ctr_state[c] = "NONE"
    /\ img_present[im]
    /\ ctr_state' = [ctr_state EXCEPT ![c] = "CREATED"]
    /\ ctr_img' = [ctr_img EXCEPT ![c] = im]
    /\ UNCHANGED <<img_present, pull_in_flight, pull_waiters, log_files, tok_state, tok_consumes>>

\* 5. StartContainer
StartContainer(c) ==
    /\ ctr_state[c] = "CREATED"
    /\ ctr_state' = [ctr_state EXCEPT ![c] = "RUNNING"]
    /\ UNCHANGED <<img_present, pull_in_flight, pull_waiters, ctr_img, log_files, tok_state, tok_consumes>>

\* 6. Async StopContainer begins (offloaded to worker pipe)
BeginAsyncStop(c) ==
    /\ ctr_state[c] = "RUNNING"
    /\ ctr_state' = [ctr_state EXCEPT ![c] = "STOPPING"]
    /\ UNCHANGED <<img_present, pull_in_flight, pull_waiters, ctr_img, log_files, tok_state, tok_consumes>>

\* 7. Async StopContainer worker completes
FinishAsyncStop(c) ==
    /\ ctr_state[c] = "STOPPING"
    /\ ctr_state' = [ctr_state EXCEPT ![c] = "EXITED"]
    /\ UNCHANGED <<img_present, pull_in_flight, pull_waiters, ctr_img, log_files, tok_state, tok_consumes>>

\* 8. RemoveContainer releases image reference
RemoveContainer(c) ==
    /\ ctr_state[c] \in {"CREATED", "EXITED"}
    /\ ctr_state' = [ctr_state EXCEPT ![c] = "NONE"]
    /\ ctr_img' = [ctr_img EXCEPT ![c] = "NONE"]
    /\ log_files' = [log_files EXCEPT ![c] = 0]
    /\ UNCHANGED <<img_present, pull_in_flight, pull_waiters, tok_state, tok_consumes>>

\* 9. Bounded CRI Log Rotation & SIGUSR1 ReopenContainerLog
RotateLog(c) ==
    /\ ctr_state[c] = "RUNNING"
    /\ log_files' = [log_files EXCEPT ![c] = IF @ < MAX_LOG_FILES THEN @ + 1 ELSE MAX_LOG_FILES]
    /\ UNCHANGED <<img_present, pull_in_flight, pull_waiters, ctr_state, ctr_img, tok_state, tok_consumes>>

\* 10. Safe ImageGC (domain can_gc_image guard: refcount == 0 /\ ~pull_in_flight)
ImageGC(im) ==
    /\ img_present[im]
    /\ ~pull_in_flight[im]
    /\ \A c \in CONTAINERS : ctr_img[c] # im
    /\ img_present' = [img_present EXCEPT ![im] = FALSE]
    /\ UNCHANGED <<pull_in_flight, pull_waiters, ctr_state, ctr_img, log_files, tok_state, tok_consumes>>

\* 11. Single-Use CRI Streaming Token lifecycle
IssueToken(t) ==
    /\ tok_state[t] \in {"FREE", "CONSUMED", "EXPIRED"}
    /\ tok_state' = [tok_state EXCEPT ![t] = "ISSUED"]
    /\ tok_consumes' = [tok_consumes EXCEPT ![t] = 0]
    /\ UNCHANGED <<img_present, pull_in_flight, pull_waiters, ctr_state, ctr_img, log_files>>

ConsumeToken(t) ==
    /\ tok_state[t] = "ISSUED"
    /\ tok_state' = [tok_state EXCEPT ![t] = "CONSUMED"]
    /\ tok_consumes' = [tok_consumes EXCEPT ![t] = @ + 1]
    /\ UNCHANGED <<img_present, pull_in_flight, pull_waiters, ctr_state, ctr_img, log_files>>

ExpireToken(t) ==
    /\ tok_state[t] = "ISSUED"
    /\ tok_state' = [tok_state EXCEPT ![t] = "EXPIRED"]
    /\ UNCHANGED <<img_present, pull_in_flight, pull_waiters, ctr_state, ctr_img, log_files, tok_consumes>>

\* 12. Abrupt Daemon SIGKILL Crash & Startup Reconciliation
DaemonCrashRecover ==
    /\ pull_in_flight' = [im \in IMAGES |-> FALSE]
    /\ pull_waiters' = [im \in IMAGES |-> 0]
    /\ ctr_state' = [c \in CONTAINERS |-> IF ctr_state[c] \in {"RUNNING", "STOPPING"} THEN "EXITED" ELSE ctr_state[c]]
    /\ tok_state' = [t \in TOKENS |-> IF tok_state[t] = "ISSUED" THEN "EXPIRED" ELSE tok_state[t]]
    /\ UNCHANGED <<img_present, ctr_img, log_files, tok_consumes>>

Next ==
    \/ \E im \in IMAGES : StartPull(im) \/ JoinPull(im) \/ FinishPull(im) \/ ImageGC(im)
    \/ \E c \in CONTAINERS, im \in IMAGES : CreateContainer(c, im)
    \/ \E c \in CONTAINERS : StartContainer(c) \/ BeginAsyncStop(c) \/ FinishAsyncStop(c) \/ RemoveContainer(c) \/ RotateLog(c)
    \/ \E t \in TOKENS : IssueToken(t) \/ ConsumeToken(t) \/ ExpireToken(t)
    \/ DaemonCrashRecover

Spec == Init /\ [][Next]_vars

\* ── Safety Invariants ──

\* INV-1: ImageGC NEVER removes an image referenced by any container
NoDanglingImageRef ==
    \A c \in CONTAINERS :
        ctr_state[c] # "NONE" => (ctr_img[c] # "NONE" /\ img_present[ctr_img[c]])

\* INV-2: No stranded pull waiters without an active single-flight worker
NoStrandedPullWaiters ==
    \A im \in IMAGES : pull_waiters[im] > 0 <=> pull_in_flight[im]

\* INV-3: Log rotation strictly obeys disk file count ceiling
BoundedLogFiles ==
    \A c \in CONTAINERS : log_files[c] <= MAX_LOG_FILES

\* INV-4: Single-use streaming token is NEVER consumed more than once per issuance
SingleUseStreamToken ==
    \A t \in TOKENS : tok_consumes[t] <= 1 /\ (tok_state[t] = "CONSUMED" => tok_consumes[t] = 1)

\* INV-5: Removed containers hold zero image references or log files
CleanRemovedContainer ==
    \A c \in CONTAINERS : ctr_state[c] = "NONE" => (ctr_img[c] = "NONE" /\ log_files[c] = 0)

====
