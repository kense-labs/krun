#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
jar="$(realpath "${TLA2TOOLS_JAR:-../kact/build/tla2tools.jar}")"
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
cp specs/tla/{PodPortLease,PodRoute,PullLifetime,CriStreamBuffer,KnixWarmPool}.{tla,cfg} "$tmp/"
cd "$tmp"
model=PodPortLease
check() {
    java -Djava.io.tmpdir="$tmp" -cp "$jar" tlc2.TLC -workers 2 -cleanup "$model.tla" >"$1.log" 2>&1
}
check base || { cat base.log; exit 1; }
grep 'No error has been found\|distinct states found' base.log
cp PodPortLease.tla original
for invariant in Exclusive LivePath Reusable; do
    case "$invariant" in
        Exclusive) sed '/^    .*held\[b\] # p$/d' original ;;
        LivePath) sed "s/!\[p\] = a/![p] = 0/" original ;;
        Reusable) sed '/^Acquire(a,p) ==/a\
    /\\ path[p] = 0
' original ;;
    esac >PodPortLease.tla
    if check "$invariant"; then echo "Mutation survived $invariant"; exit 1; fi
    grep -q "Invariant $invariant is violated" "$invariant.log" || { cat "$invariant.log"; exit 1; }
    echo "Detected mutation for $invariant"
done

model=PodRoute
check route || { cat route.log; exit 1; }
grep 'No error has been found\|distinct states found' route.log
cp PodRoute.tla original
for invariant in RouteOwnership NoRetarget; do
    case "$invariant" in
        RouteOwnership) sed 's/IF link = g THEN/IF TRUE THEN/' original ;;
        NoRetarget) sed 's/IF cached = live THEN/IF TRUE THEN/' original ;;
    esac >PodRoute.tla
    if check "$invariant"; then echo "Mutation survived $invariant"; exit 1; fi
    grep -q "Invariant $invariant is violated" "$invariant.log" || { cat "$invariant.log"; exit 1; }
    echo "Detected mutation for $invariant"
done

model=PullLifetime
check pull || { cat pull.log; exit 1; }
grep 'No error has been found\|distinct states found' pull.log
cp PullLifetime.cfg original.cfg
for fault in client leak http https; do
    case "$fault" in
        client) expected="Invariant SharedPull is violated" ;;
        leak) expected="Invariant NoOrphan is violated" ;;
        http|https) expected="Temporal propert" ;;
    esac
    sed "s/\"none\"/\"$fault\"/" original.cfg >PullLifetime.cfg
    if check "$fault"; then echo "Mutation survived $fault"; exit 1; fi
    grep -q "$expected" "$fault.log" || { cat "$fault.log"; exit 1; }
    echo "Detected PullLifetime mutation for $fault"
done

model=KnixWarmPool
check warmpool || { cat warmpool.log; exit 1; }
grep 'No error has been found\|distinct states found' warmpool.log
cp KnixWarmPool.tla original
for invariant in NoDoubleCheckout FailClosedSeal ZeroOrphansOnShutdown; do
    case "$invariant" in
        NoDoubleCheckout) sed '/^Dispatch(j, p, w) ==/,/^$/ s/wState\[w\] = "idle"/wState[w] # "dead"/' original ;;
        FailClosedSeal) sed 's/(wProfile\[w\] = 0 \\\/ wProfile\[w\] = p)/TRUE/' original ;;
        ZeroOrphansOnShutdown) sed 's/wState'\'' = \[w \\in Workers |-> "dead"\]/UNCHANGED wState/' original ;;
    esac >KnixWarmPool.tla
    if check "$invariant"; then echo "Mutation survived $invariant"; exit 1; fi
    grep -q "Invariant $invariant is violated" "$invariant.log" || { cat "$invariant.log"; exit 1; }
    echo "Detected KnixWarmPool mutation for $invariant"
done

model=CriStreamBuffer
check buffers || { cat buffers.log; exit 1; }
grep 'No error has been found\|distinct states found' buffers.log
cp "$model.tla" original
for invariant in Bounded Readable Fresh; do
    case "$invariant" in
        Bounded) sed 's/used\[s\] + n <= Cap/used[s] + n <= Cap + 1/' original ;;
        Readable) sed 's/THEN last ELSE high/THEN last ELSE last/' original ;;
        Fresh) sed 's/!\[s\] = 0/![s] = @/' original ;;
    esac >"$model.tla"
    if check "$invariant"; then echo "Mutation survived $invariant"; exit 1; fi
    grep -q "Invariant $invariant is violated" "$invariant.log" || { cat "$invariant.log"; exit 1; }
    echo "Detected CriStreamBuffer mutation for $invariant"
done
