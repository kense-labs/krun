# CRI start admission

Run `make verify-launch` with Java 21, TLC 1.8.0 and Z3. Set
`TLA2TOOLS_JAR` to the local jar. The eight-worker model checks that a
container starts at most once and that all requests settle under weak
fairness. Each negative case must identify its own failed property and
finish with an empty queue.

The SMT check concerns two successful Unix workers resolving the same ID.
It binds the lock scope, read order, error branch and state transition to
the checked-in sources. It assumes the process locks supplied by the OS
exclude each other and that successful writes are visible after unlock.
It does not model a filesystem failure. Review the source bindings before
updating any digest. Three mutations check contention handling, the final
state and the position of the read.

`tests/cri_start_race.py` uses independent CRI connections and mixed full
and abbreviated IDs, then checks the runtime audit log and guest output.

The source checks also track publication of new children and Pod retirement.
`tests/cri_sandbox_race.py` exercises the filesystem locks, competing CRI
clients, restart and offline quarantine of legacy records. The launch model
itself only covers container start admission.

Container operations resolve short IDs before selecting a lock in
`containers_meta`. IDs with the same first two hex digits share one lock.
Removing a snapshot leaves the lock in place for retries. The source checks
also cover the order of the resource update, image reference and deletion
steps. Failure recovery is exercised by `tests/cri_projection.py` and
`tests/cri_inventory.py`.

For the Linux multiplexed supervisor, a complete request with a missing
reply is reconciled against the launch receipt. Without a matching receipt
the container stays Unknown. The source checks cover the position of this
decision relative to fallback. `tests/cri_supervision.py` delays a reply,
exercises the receipt and checks that no second dispatch occurs.

The December 31 source binding review compared the four changed files
against 398103c. The Unix probe stub and the Windows probe, bind, Job and
poll changes preserve the Unix launch admission order. The transport
changes cover DNS, VIP proxy checks and Windows status dispatch. The
launch model does not establish correctness of those platform operations.
