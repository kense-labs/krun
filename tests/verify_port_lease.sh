#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
jar="$(realpath "${TLA2TOOLS_JAR:-../kact/build/tla2tools.jar}")"
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
cp specs/tla/{PodPortLease,PodRoute}.{tla,cfg} "$tmp/"
cd "$tmp"
model=PodPortLease
check() {
    java -cp "$jar" tlc2.TLC -workers 2 -cleanup "$model.tla" >"$1.log" 2>&1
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
