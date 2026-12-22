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
