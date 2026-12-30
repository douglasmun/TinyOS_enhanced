#!/usr/bin/env bash
#=============================================================================
# verify-ktimer.sh - delta-list kernel timers (ktimer selftest)
#
# Mirrors verify-guard-sync.sh. Builds with -DTINYOS_FAULT_INJECT, boots
# headless QEMU, drives the hidden `ktimertest` shell command via
# tools/qemu_typist.py, and greps the serial log for the [KTIMER] verdict.
#
# Verdict contract (read by verify/run-all.sh):
#   prints a single `RESULT: PASS|FAIL|INCONCLUSIVE ...` line at column 0
#   exit 0 = PASS, 1 = FAIL, 2 = INCONCLUSIVE / harness problem
#=============================================================================
set -uo pipefail
cd "$(dirname "$0")/.."

SERIAL="$(mktemp /tmp/ktimer-serial.XXXXXX)"
TRACE="$(mktemp /tmp/ktimer-qemu.XXXXXX)"
MON_SOCK="$(mktemp -u /tmp/ktimer-mon.XXXXXX)"
QEMU_PID=""

cleanup() {
    [ -n "$QEMU_PID" ] && kill "$QEMU_PID" 2>/dev/null
    rm -f "$SERIAL" "$TRACE" "$MON_SOCK"
    # Fault-inject objects must never linger in the tree (run-all.sh relies on
    # this; -DTINYOS_FAULT_INJECT builds are not in the .d dependency graph).
    make clean >/dev/null 2>&1
}
trap cleanup EXIT

# --- preconditions: the kernel-side hooks must exist, else this proves nothing
if ! grep -q "ktimer_selftest" src/ktimer.c; then
    echo "RESULT: INCONCLUSIVE -- ktimer_selftest missing from src/ktimer.c"
    exit 2
fi
if ! grep -q '"ktimertest"' src/shell.c; then
    echo "RESULT: INCONCLUSIVE -- ktimertest shell command not wired in src/shell.c"
    exit 2
fi
if ! grep -q 'src/ktimer.c' Makefile; then
    echo "RESULT: INCONCLUSIVE -- src/ktimer.c not in Makefile SRC"
    exit 2
fi

# --- build (fault-inject flavor) ---
if ! make clean >/dev/null 2>&1 \
   || ! make EXTRA_CFLAGS=-DTINYOS_FAULT_INJECT >/dev/null 2>&1; then
    echo "RESULT: INCONCLUSIVE -- build failed"
    exit 2
fi
cp kernel.elf iso/boot/kernel.elf
if ! i686-elf-grub-mkrescue -o dist/tinyos.iso iso >/dev/null 2>&1; then
    echo "RESULT: INCONCLUSIVE -- grub-mkrescue failed"
    exit 2
fi

# --- launch headless QEMU ---
qemu-system-i386 \
    -cpu Broadwell,+rdrand,+rdseed \
    -cdrom dist/tinyos.iso -boot d -m 256M \
    -netdev user,id=net0 \
    -device e1000,netdev=net0,mac=52:54:00:12:34:56 \
    -serial file:"$SERIAL" \
    -monitor unix:"$MON_SOCK",server,nowait \
    -no-reboot -d int,cpu_reset -D "$TRACE" -display none &
QEMU_PID=$!

# --- drive boot + the hidden command ---
TINYOS_SERIAL="$SERIAL" \
TINYOS_MON_SOCK="$MON_SOCK" \
TINYOS_PASSWORD="${TINYOS_PASSWORD:-rootpass1}" \
TINYOS_FOLLOWUP_TIMEOUT=600 \
TINYOS_EXEC_CMD="ktimertest" \
TINYOS_EXPECT="KTIMER] VERDICT" \
    python3 tools/qemu_typist.py >/dev/null 2>&1

# --- evaluate ---
# Strip CR, drop EDR noise, isolate our tagged lines.
LOG="$(tr -d '\r' < "$SERIAL" | grep -v 'Suspicious')"

if echo "$LOG" | grep -qE 'Triple fault|KERNEL PANIC|CONTROL-DEAD'; then
    echo "RESULT: FAIL -- kernel crash during ktimer selftest"
    exit 1
fi

VERDICT_LINE="$(echo "$LOG" | grep -a '\[KTIMER\] VERDICT:' | head -1)"
if [ -z "$VERDICT_LINE" ]; then
    echo "RESULT: INCONCLUSIVE -- no [KTIMER] VERDICT line in serial output"
    exit 2
fi

PASS_COUNT="$(echo "$LOG" | grep -a '\[KTIMER\] ' | grep -cE ': PASS$')"
FAIL_COUNT="$(echo "$LOG" | grep -a '\[KTIMER\] ' | grep -cE ': FAIL$')"

if echo "$VERDICT_LINE" | grep -q 'VERDICT: PASS' && [ "$FAIL_COUNT" -eq 0 ]; then
    echo "RESULT: PASS -- ktimer selftest ($PASS_COUNT assertions)"
    exit 0
fi

echo "RESULT: FAIL -- ktimer selftest ($PASS_COUNT pass / $FAIL_COUNT fail): $VERDICT_LINE"
exit 1
