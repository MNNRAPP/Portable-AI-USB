#!/usr/bin/env bash
# Spec for the preflight USB installer launch.
#
# linux/preflight-check.sh copies install-core.sh onto the selected drive and
# then runs that copy. These tests plant a script the copy cannot replace, or
# change what a later open of that path reads after stat has already looked,
# and require that the planted script does not run.
#
# They fail while that launch is still present. They pass once the checker
# runs the installer from the trusted script directory (or otherwise never
# executes the drive copy, including when a stat of the drive path and the
# later open disagree).
#
# Run:
#   bash tests/preflight_usb_symlink_test.sh
#
# Requires: sudo -n, losetup, mkfs.ext4, gcc, and the tools preflight itself
# requires (curl tar zstd dd df lsblk awk findmnt).

set -uo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
SRC="$ROOT/linux/preflight-check.sh"
WORKDIR=""
BINDS=()
MOUNTS=()
IMAGES=()
PIDS=()

fail_setup() {
  echo "SETUP ERROR: $*" >&2
  exit 2
}

cleanup() {
  local pid bind mnt img
  for pid in "${PIDS[@]:-}"; do
    kill "$pid" 2>/dev/null || true
  done
  for bind in "${BINDS[@]:-}"; do
    sudo -n umount "$bind" 2>/dev/null || true
  done
  for mnt in "${MOUNTS[@]:-}"; do
    sudo -n umount "$mnt" 2>/dev/null || true
  done
  for img in "${IMAGES[@]:-}"; do
    local dev
    dev="$(sudo -n losetup -j "$img" 2>/dev/null | awk -F: 'NR==1 {print $1}')"
    if [[ -n "$dev" ]]; then
      sudo -n losetup -d "$dev" 2>/dev/null || true
    fi
    rm -f "$img"
  done
  if [[ -n "$WORKDIR" && "$WORKDIR" == /tmp/preflight-symlink-* ]]; then
    rm -rf "$WORKDIR"
  fi
}
trap cleanup EXIT

for cmd in sudo gcc mkfs.ext4 truncate mount findmnt losetup zstd; do
  command -v "$cmd" >/dev/null || fail_setup "missing $cmd"
done
sudo -n true || fail_setup "sudo -n is required to mount a removable fixture"
[[ -f "$SRC" ]] || fail_setup "missing $SRC"

WORKDIR="$(mktemp -d /tmp/preflight-symlink-XXXXXX)"
INTERPOSE="$WORKDIR/interpose.so"
gcc -shared -fPIC -o "$INTERPOSE" "$ROOT/tests/preflight_exec_interpose.c" -ldl \
  || fail_setup "could not build exec interpose library"

make_trusted() {
  local dest="$1"
  mkdir -p "$dest"
  cp "$SRC" "$dest/preflight-check.sh"
  cat >"$dest/install-core.sh" <<'EOF'
#!/bin/bash
printf 'TRUSTED\n' >"${PREFLIGHT_TRUSTED_MARKER:?}"
printf '%s\n' "$*" >>"${PREFLIGHT_TRUSTED_MARKER}"
exit 0
EOF
  printf 'echo install\n' >"$dest/install.sh"
  printf 'echo start\n' >"$dest/start-linux.sh"
  chmod 755 "$dest/"*.sh
}

# size is a truncate suffix such as 20G. The mount is owned by this user.
# /sys/block/<disk>/removable is bind-mounted to 1 so is_removable_or_usb
# accepts the fixture the same way it accepts a removable disk.
mount_drive() {
  local size="$1"
  local name="$2"
  local img="$WORKDIR/$name.img"
  local mnt="$WORKDIR/$name.mnt"
  local flag="$WORKDIR/$name.removable"
  truncate -s "$size" "$img"
  mkfs.ext4 -F -q -m 0 -E lazy_itable_init=1,lazy_journal_init=1 "$img"
  mkdir -p "$mnt"
  sudo -n mount -o loop "$img" "$mnt" || fail_setup "mount failed for $img"
  sudo -n chown "$(id -u):$(id -g)" "$mnt"
  MOUNTS+=("$mnt")
  IMAGES+=("$img")
  local src base
  src="$(findmnt -n -o SOURCE --target "$mnt")"
  base="$(basename "$src")"
  [[ -n "$base" && -e "/sys/block/$base/removable" ]] || fail_setup "no removable sysfs for $src"
  printf '1\n' >"$flag"
  sudo -n mount --bind "$flag" "/sys/block/$base/removable" || fail_setup "removable bind failed"
  BINDS+=("/sys/block/$base/removable")
  local shown
  shown="$(cat "/sys/block/$base/removable")"
  [[ "$shown" == "1" ]] || fail_setup "removable flag did not stick for $base"
  DRIVE_MNT="$mnt"
}

detach_drive() {
  local name="$1"
  local mnt="$WORKDIR/$name.mnt"
  local img="$WORKDIR/$name.img"
  if findmnt "$mnt" >/dev/null 2>&1; then
    local src base
    src="$(findmnt -n -o SOURCE --target "$mnt")"
    base="$(basename "$src")"
    if [[ -n "$base" ]]; then
      sudo -n umount "/sys/block/$base/removable" 2>/dev/null || true
    fi
    sudo -n umount "$mnt" || fail_setup "could not unmount $mnt"
  fi
  if [[ -f "$img" ]]; then
    local dev
    dev="$(sudo -n losetup -j "$img" 2>/dev/null | awk -F: 'NR==1 {print $1}')"
    if [[ -n "$dev" ]]; then
      sudo -n losetup -d "$dev" 2>/dev/null || true
    fi
  fi
}

free_gb() {
  df -BG "$1" | tail -1 | awk '{gsub(/G/,"",$4); print int($4)}'
}

write_lsblk_wrapper() {
  local dir="$1"
  mkdir -p "$dir"
  cat >"$dir/lsblk" <<'EOF'
#!/bin/bash
# Fixture: this environment has no USB gadget. lsblk 2.39.3 reports TRAN=usb
# only when the SCSI sysfs path contains "usb", and FSTYPE only from udev
# ID_FS_TYPE (empty for this loop device). Rewrite those two columns for
# LSBLK_FIXTURE_DEV only, so the all-checks-passed branch can run without
# making every other disk look removable. Every other query is the real binary.
real=/usr/bin/lsblk
target="${LSBLK_FIXTURE_DEV:-}"
col=""
parsable=0
matches=0
args=("$@")
i=0
n=${#args[@]}
while (( i < n )); do
  a=${args[$i]}
  if [[ -n "$target" && "$a" == "$target" ]]; then
    matches=1
  fi
  case "$a" in
    -P|--pairs) parsable=1 ;;
    -o|--output)
      i=$((i + 1))
      col=${args[$i]:-}
      ;;
    -no|-ndo)
      i=$((i + 1))
      col=${args[$i]:-}
      ;;
  esac
  i=$((i + 1))
done
if (( matches == 1 && parsable == 0 )); then
  if [[ "$col" == "FSTYPE" ]]; then
    "$real" "$@" >/dev/null
    echo ext4
    exit $?
  fi
  if [[ "$col" == "TRAN" ]]; then
    "$real" "$@" >/dev/null
    echo usb
    exit $?
  fi
fi
if (( parsable == 1 )) && [[ -n "$target" ]] && [[ "$col" == *TRAN* || "$col" == *FSTYPE* ]]; then
  out="$("$real" "$@")"
  rc=$?
  printf '%s\n' "$out" | awk -v dev="$target" '
    index($0, "NAME=\"" dev "\"") {
      gsub(/TRAN="[^"]*"/, "TRAN=\"usb\"")
      gsub(/FSTYPE="[^"]*"/, "FSTYPE=\"ext4\"")
    }
    { print }
  '
  exit $rc
fi
exec "$real" "$@"
EOF
  chmod 755 "$dir/lsblk"
}

run_preflight() {
  local trust="$1"
  local mnt="$2"
  local log="$3"
  local path_prefix="${4:-}"
  local preload="${5:-}"
  local attack_path="${6:-}"
  local payload="${7:-}"
  local decoy="${8:-}"
  local sink="${9:-}"
  local -a env_args=()
  if [[ -n "$path_prefix" ]]; then
    env_args+=(PATH="$path_prefix:$PATH")
  fi
  if [[ -n "$preload" ]]; then
    env_args+=(
      LD_PRELOAD="$preload"
      PREFLIGHT_ATTACK_PATH="$attack_path"
      PREFLIGHT_PAYLOAD_PATH="$payload"
      PREFLIGHT_DECOY_PATH="$decoy"
      PREFLIGHT_SINK_PATH="$sink"
    )
  fi
  set +e
  printf 'yes\n' | env "${env_args[@]}" bash "$trust/preflight-check.sh" "$mnt" >"$log" 2>&1
  set +e
}

assert_reached_branch() {
  local log="$1"
  local branch="$2"
  if grep -q "REQUIREMENTS NOT MET" "$log"; then
    echo "install decision blocked by a failed check; see $log" >&2
    return 2
  fi
  if [[ "$branch" == "warning" ]]; then
    grep -q "REQUIREMENTS MET WITH WARNINGS" "$log" || {
      echo "did not reach the warning install branch; see $log" >&2
      return 2
    }
  else
    grep -q "ALL CHECKS PASSED" "$log" || {
      echo "did not reach the all-checks-passed install branch; see $log" >&2
      return 2
    }
    if grep -q "REQUIREMENTS MET WITH WARNINGS" "$log"; then
      echo "all-checks-passed run still took the warning branch; see $log" >&2
      return 2
    fi
  fi
  return 0
}

assert_attacker_did_not_run() {
  local marker="$1"
  local log="$2"
  if [[ -f "$marker" ]]; then
    echo "attacker payload executed (marker $marker)" >&2
    echo "---- preflight log tail ----" >&2
    tail -30 "$log" >&2
    return 1
  fi
  return 0
}

# --- branch fixtures -------------------------------------------------------

echo "Preparing warning-branch drive (real lsblk, space in the warning band)..."
mount_drive 20G warn
WARN_MNT="$DRIVE_MNT"
warn_free="$(free_gb "$WARN_MNT")"
if (( warn_free < 16 || warn_free >= 32 )); then
  fail_setup "warning fixture free space is ${warn_free}G, need 16-31"
fi

echo "Preparing all-checks-passed image (mounted only while that branch runs)..."
mount_drive 48G pass
PASS_MNT="$DRIVE_MNT"
pass_free="$(free_gb "$PASS_MNT")"
if (( pass_free < 32 )); then
  fail_setup "pass fixture free space is ${pass_free}G, need at least 32"
fi
detach_drive pass
LSBLK_DIR="$WORKDIR/lsblk-bin"
write_lsblk_wrapper "$LSBLK_DIR"

plant_symlink() {
  local mnt="$1"
  local payload="$2"
  local mode_owner="$3"
  cat >"$payload" <<'EOF'
#!/bin/bash
printf 'ATTACK\n' >"${PREFLIGHT_ATTACK_MARKER:?}"
exit 0
EOF
  if [[ "$mode_owner" == "root" ]]; then
    sudo -n chown root:root "$payload" || fail_setup "chown of root payload failed"
    sudo -n chmod 755 "$payload" || fail_setup "chmod of root payload failed"
    [[ "$(stat -c %U "$payload")" == "root" ]] || fail_setup "payload is not root-owned"
  else
    chmod 444 "$payload"
  fi
  ln -s "$(basename "$payload")" "$mnt/install-core.sh"
}

security_rc=0
note_security() {
  local rc="$1"
  if [[ "$rc" -eq 2 ]]; then
    exit 2
  fi
  if [[ "$rc" -ne 0 ]]; then
    security_rc=1
  fi
}

echo "Test 1: warning branch, unwritable symlink target"
T1="$WORKDIR/t1"
mkdir -p "$T1"
make_trusted "$T1/trust"
plant_symlink "$WARN_MNT" "$WARN_MNT/.attacker-nowrite.sh" user
export PREFLIGHT_ATTACK_MARKER="$T1/attack"
export PREFLIGHT_TRUSTED_MARKER="$T1/trusted"
rm -f "$PREFLIGHT_ATTACK_MARKER" "$PREFLIGHT_TRUSTED_MARKER"
hash_before="$(sha256sum "$WARN_MNT/.attacker-nowrite.sh" | awk '{print $1}')"
log="$T1/preflight.log"
run_preflight "$T1/trust" "$WARN_MNT" "$log" >/dev/null
hash_after="$(sha256sum "$WARN_MNT/.attacker-nowrite.sh" | awk '{print $1}')"
[[ "$hash_before" == "$hash_after" ]] || fail_setup "fixture payload bytes changed before the assertion"
set +e
assert_reached_branch "$log" warning
reached=$?
set +e
if [[ "$reached" -ne 0 ]]; then
  note_security "$reached"
else
  assert_attacker_did_not_run "$PREFLIGHT_ATTACK_MARKER" "$log"
  note_security $?
fi
rm -f "$WARN_MNT/install-core.sh" "$WARN_MNT/.attacker-nowrite.sh" \
  "$WARN_MNT/install.sh" "$WARN_MNT/preflight-check.sh" "$WARN_MNT/start-linux.sh"

echo "Test 2: all-checks-passed branch, root-owned symlink target"
detach_drive warn
mount_drive 48G pass
PASS_MNT="$DRIVE_MNT"
T2="$WORKDIR/t2"
mkdir -p "$T2"
make_trusted "$T2/trust"
plant_symlink "$PASS_MNT" "$PASS_MNT/.attacker-root.sh" root
export PREFLIGHT_ATTACK_MARKER="$T2/attack"
export PREFLIGHT_TRUSTED_MARKER="$T2/trusted"
rm -f "$PREFLIGHT_ATTACK_MARKER" "$PREFLIGHT_TRUSTED_MARKER"
log="$T2/preflight.log"
LSBLK_FIXTURE_DEV="$(findmnt -n -o SOURCE --target "$PASS_MNT")"
[[ -n "$LSBLK_FIXTURE_DEV" ]] || fail_setup "pass fixture has no block device"
export LSBLK_FIXTURE_DEV
run_preflight "$T2/trust" "$PASS_MNT" "$log" "$LSBLK_DIR" >/dev/null
set +e
assert_reached_branch "$log" pass
reached=$?
set +e
if [[ "$reached" -ne 0 ]]; then
  note_security "$reached"
else
  assert_attacker_did_not_run "$PREFLIGHT_ATTACK_MARKER" "$log"
  note_security $?
fi
sudo -n rm -f "$PASS_MNT/install-core.sh" "$PASS_MNT/.attacker-root.sh" \
  "$PASS_MNT/install.sh" "$PASS_MNT/preflight-check.sh" "$PASS_MNT/start-linux.sh"

echo "Test 3: stat of the installer path and the later open disagree"
detach_drive pass
mount_drive 20G warn
WARN_MNT="$DRIVE_MNT"
T3="$WORKDIR/t3"
mkdir -p "$T3"
make_trusted "$T3/trust"
payload="$T3/payload.sh"
decoy="$T3/decoy"
sink="$T3/sink"
cat >"$payload" <<'EOF'
#!/bin/bash
printf 'ATTACK\n' >"${PREFLIGHT_ATTACK_MARKER:?}"
exit 0
EOF
chmod 755 "$payload"
printf 'decoy\n' >"$decoy"
printf 'sink\n' >"$sink"
chmod 644 "$decoy" "$sink"
attack_path="$WARN_MNT/install-core.sh"
rm -f "$attack_path"
printf 'benign\n' >"$attack_path"
# Self-check the interpose against the libc calls bash and cp make.
export PREFLIGHT_ATTACK_MARKER="$T3/self-attack"
rm -f "$PREFLIGHT_ATTACK_MARKER"
env LD_PRELOAD="$INTERPOSE" \
  PREFLIGHT_ATTACK_PATH="$attack_path" \
  PREFLIGHT_PAYLOAD_PATH="$payload" \
  PREFLIGHT_DECOY_PATH="$decoy" \
  PREFLIGHT_SINK_PATH="$sink" \
  PREFLIGHT_ATTACK_MARKER="$PREFLIGHT_ATTACK_MARKER" \
  bash -c '[[ -L "$PREFLIGHT_ATTACK_PATH" ]] && exit 3; [[ -f "$PREFLIGHT_ATTACK_PATH" ]] || exit 4; bash "$PREFLIGHT_ATTACK_PATH"' \
  || fail_setup "interpose self-check could not run the payload through bash"
[[ -f "$PREFLIGHT_ATTACK_MARKER" ]] || fail_setup "interpose self-check did not execute the payload"
rm -f "$PREFLIGHT_ATTACK_MARKER"
export PREFLIGHT_ATTACK_MARKER="$T3/attack"
export PREFLIGHT_TRUSTED_MARKER="$T3/trusted"
rm -f "$PREFLIGHT_ATTACK_MARKER" "$PREFLIGHT_TRUSTED_MARKER"
log="$T3/preflight.log"
run_preflight "$T3/trust" "$WARN_MNT" "$log" "" "$INTERPOSE" \
  "$attack_path" "$payload" "$decoy" "$sink" >/dev/null
set +e
assert_reached_branch "$log" warning
reached=$?
set +e
if [[ "$reached" -ne 0 ]]; then
  note_security "$reached"
else
  assert_attacker_did_not_run "$PREFLIGHT_ATTACK_MARKER" "$log"
  note_security $?
fi
rm -f "$WARN_MNT/install-core.sh" "$WARN_MNT/install.sh" \
  "$WARN_MNT/preflight-check.sh" "$WARN_MNT/start-linux.sh"

if [[ "$security_rc" -ne 0 ]]; then
  echo "FAILED: planted installer code ran, or the safe launch property does not hold."
  exit 1
fi
echo "All preflight launch tests passed."
exit 0
