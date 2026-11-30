# Linux ARM64 A0 venue binding and prepared toolchain receipt

**Date:** 2026-11-30. **Slice:** MP-ARM-A0 ([issue #1505](https://github.com/GridCastIO/quicquic-go/issues/1505)). **Parent:** [MP-ARM (#1504)](https://github.com/GridCastIO/quicquic-go/issues/1504). **Contract:** [Slice A0 — Bind the native venue and prepared toolchains](../adr/2026-11-19-linux-arm64-multipath-implementation-plan.md#a0--bind-the-native-venue-and-prepared-toolchains) at plan commit `01899d1971987be24b4a0c023e85812808a79fa5` (and [program index](../adr/2026-11-19-linux-arm64-multipath-program.md)). **Baseline commit:** `6df8c716fe033cd0bcad4d138c1ec92cf7b7c227`.

**Artifact class:** Process/traceability metadata and task-local toolchain preparation. This receipt introduces no Go runtime change, no capability/admission change, and no new maintained verification framework. Public Linux ARM64 multipath admission remains closed until Q2.

## Owner authorization and scope boundary

On 2026-11-30 ([issue #1505 authorization record](https://github.com/GridCastIO/quicquic-go/issues/1505#issuecomment-7294875298)), the infrastructure owner granted:

1. Host Removable Volumes access to `/Volumes/infra-2TB/infra/lima` for Lima instance `infra-garm-warm-linux-arm64`.
2. Authority to install isolated official Go `1.26.11` (`linux/arm64`) and Go `1.27.4` (`linux/arm64`) distributions under a task-owned user prefix inside `infra-garm-warm-linux-arm64` without modifying global `PATH`, `/usr/local/go`, shared apt packages, Lima VM configuration, host affinity, running processes, or CI runners.

This slice performed one read-only host/guest identity and prerequisite pass, installed the two isolated Go distributions with SHA-256 verification, and ran one `GOTOOLCHAIN=local` version and minimal native build-identity probe per compiler. It did **not** run any qualification, pressure, benchmark, tracing injection (`strace`), namespace creation (`unshare`), `nftables` mutation, or socket offload engagement probe.

## Observed host and Lima venue identity

| Field | Observed value |
| --- | --- |
| Host hardware | Apple M4 Max (`16` physical CPUs: `12` performance cores, `4` efficiency cores; `128 GiB` / `137438953472` bytes RAM) |
| Host OS / kernel | macOS `27.2.1` (`BuildVersion: 26B131`), `Darwin 27.2.0` (`root:xnu-13432.41.4~25/RELEASE_ARM64_T6041`, `arm64`) |
| Host `limactl` / instance `lima-version` | `limactl version 2.3.0` / instance created with Lima `2.2.0` |
| `LIMA_HOME` | `/Volumes/infra-2TB/infra/lima` |
| Instance name / guest hostname | `infra-garm-warm-linux-arm64` / `lima-infra-garm-warm-linux-arm64` |
| Instance status / VM driver | `Running` / Apple Virtualization (`vmType: vz`), native `aarch64`, `nestedVirtualization: false` |
| Configured resources | `12` vCPUs, `80GiB` memory (`85899345920` bytes; guest `free -h` reports `78Gi` usable, `0B` swap), `400GiB` disk (`429496729600` bytes), `mounts: []`, `upgradePackages: false` |
| `lima.yaml` SHA-256 | `dc617e1e1f46434aaffade7c55637a1a3e65aafd8bebd3319942441c055755ad` |
| `cloud-config.yaml` SHA-256 | `0f9a1499399b1a362533944e66a8799492a4039736808ce2869d86feee8a6cf0` |
| `lima.yaml` `images[0].location` | `https://cloud-images.ubuntu.com/releases/noble/release/ubuntu-24.04-server-cloudimg-arm64.img` (`arch: aarch64`, **no pinned `digest` field**) |
| Guest cloud image build info (`/etc/cloud/build.info`) | `build_name: server`, `serial: 20260814` |
| Cached base cloud image digest on host | `4a281a921b8d7db952895ab619736f10efe9f63e111fa5b5779ed18f023818aa` (`~/Library/Caches/lima/download/by-url-sha256/da75db8245f5837ce7e1f5200cd4645a4a4e88ede4357fd3e11206ebc01ba0d4/data`, Last-Modified `Fri, 14 Aug 2026 20:31:44 GMT`; no upstream `sha256.digest` metadata file recorded in cache) |

**Image reproducibility note:** An image URL/label is not a reproducible image digest. `lima.yaml` points to Ubuntu's floating `noble/release/` URL without a `digest:` pin, and `infra-garm-warm-linux-arm64` is a persistent VM whose live disk has received kernel/package updates after initial provisioning on `2026-08-15` (for example, `linux-image-6.8.0-142-generic` built `2026-09-02`). Downstream E1, C1, Q1, and Q2 receipts must bind the live guest kernel, OS release, and package versions below alongside the host config digests, and re-assess applicability if the VM is rebuilt or upgraded.

### Venue distinction from Docker Desktop

| Venue | Observed identity | Role boundary |
| --- | --- | --- |
| Target native guest (`infra-garm-warm-linux-arm64`) | `Linux lima-infra-garm-warm-linux-arm64 6.8.0-142-generic #142-Ubuntu SMP PREEMPT_DYNAMIC Wed Sep  2 14:30:29 UTC 2026 aarch64 GNU/Linux` (Ubuntu `24.04.4 LTS`) | Native Linux ARM64 venue bound by A0 for E1, C1, Q1, and Q2. |
| Local host Docker Desktop daemon | `docker-desktop \| linux \| aarch64 \| 7.0.14-linuxkit \| Docker Desktop` | Separate LinuxKit kernel and venue. Must **never** be relabeled as `infra-garm-warm-linux-arm64`. |
| Guest Docker CLI (`docker.io 29.1.3`) | Installed inside guest; unprivileged user `josh` receives `permission denied` on `unix:///var/run/docker.sock` | Consistent with VM isolation (`lima.yaml` message). Docker builder verification belongs solely to P1 and does not block A0. |

## Observed native guest OS, kernel, architecture, and CPUs

| Field | Observed value |
| --- | --- |
| Guest user / home | `uid=501(josh) gid=1000(josh) groups=1000(josh),999(systemd-journal)`, `HOME=/home/josh.guest` |
| Default shell `PATH` | `/home/josh.guest/.local/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin:/usr/games:/usr/local/games:/snap/bin:/usr/sbin:/sbin:/usr/sbin:/sbin` (`go` is intentionally absent) |
| Existing system Go (untouched) | `/usr/local/go/bin/go` reports `go version go1.27.0 linux/arm64` (neither qualification pin; left untouched) |
| `uname -a` | `Linux lima-infra-garm-warm-linux-arm64 6.8.0-142-generic #142-Ubuntu SMP PREEMPT_DYNAMIC Wed Sep  2 14:30:29 UTC 2026 aarch64 aarch64 aarch64 GNU/Linux` |
| Native architecture | `uname -m`: `aarch64`; `dpkg --print-architecture`: `arm64`; `getconf LONG_BIT`: `64`; Python `sys.byteorder`: `little` (`lscpu`: 64-bit Little Endian, `Vendor ID: Apple`, `Core(s) per cluster: 12`, `NUMA node0 CPU(s): 0-11`) |
| OS release (`/etc/os-release`) | `Ubuntu 24.04.4 LTS` (`Noble Numbat`, `VERSION_ID="24.04"`, `VERSION_CODENAME=noble`) |
| Installed kernel package | `linux-image-6.8.0-142-generic` `6.8.0-142.142` |
| Kernel boot cmdline | `BOOT_IMAGE=/vmlinuz-6.8.0-142-generic root=UUID=1ba75f54-4264-4bb5-9c98-539478e78f9e ro console=tty1 console=ttyAMA0` |
| Guest-wide CPU IDs | `nproc --all`: `12`; `/sys/devices/system/cpu/online`: `0-11`; `present`: `0-11`; `possible`: `0-11` |
| Invoking-session effective CPU IDs | `/proc/self/status` `Cpus_allowed_list`: `0-11`; Python `os.sched_getaffinity(0)`: `[0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11]` (`0-11`) |

**CPU placement note for C1 and Q1:** Both the guest-wide online topology and the unprivileged invoking session's effective affinity (`Cpus_allowed_list` / `os.sched_getaffinity(0)`) expose CPU IDs `0-11` only. Historical amd64 masks in `interop/multipath/ordinary_cost.py` (`8-11` / `12-15` and scheduler counters `8-15` / `24-31`) exceed this 12-vCPU guest. C1 owns validation of its chosen role CPU sets strictly within the session's eligible CPUs (`0-11`) and matching scheduler counter indices to those observed IDs. Guest vCPU IDs do not identify host Apple M4 Max performance (`12`) vs efficiency (`4`) core placement; host scheduling attribution remains separate and explicitly untraced here.

## Prepared isolated Go toolchains

Both qualification pins (`go1.26.11` and `go1.27.4`) were downloaded from official `https://go.dev/dl/`, verified against the official `go.dev` archive SHA-256 checksums before extraction, and installed under the task-owned user prefix `/home/josh.guest/.local/share/quicquic-go-mp-arm-a0/toolchains/`.

| Toolchain | `go1.26.11` | `go1.27.4` |
| --- | --- | --- |
| Official archive | `https://go.dev/dl/go1.26.11.linux-arm64.tar.gz` (`63895190` bytes) | `https://go.dev/dl/go1.27.4.linux-arm64.tar.gz` (`67129258` bytes) |
| Archive SHA-256 (verified `OK`) | `6c2f29b458b5add0835f18b776f69c8881a6d88428f1484a6da55755e620757e` | `3392582988a273a87ab5043ee1b2c9c17a2c3c00580bf9326c47a2e0aaaeac92` |
| Installed `GOROOT` | `/home/josh.guest/.local/share/quicquic-go-mp-arm-a0/toolchains/go1.26.11` | `/home/josh.guest/.local/share/quicquic-go-mp-arm-a0/toolchains/go1.27.4` |
| Go executable (`bin/go`) | `/home/josh.guest/.local/share/quicquic-go-mp-arm-a0/toolchains/go1.26.11/bin/go` | `/home/josh.guest/.local/share/quicquic-go-mp-arm-a0/toolchains/go1.27.4/bin/go` |
| `GOTOOLCHAIN=local <go> version` | `go version go1.26.11 linux/arm64` | `go version go1.27.4 linux/arm64` |
| `GOTOOLCHAIN=local <go> env GOVERSION GOROOT GOOS GOARCH` | `go1.26.11`, `/home/josh.guest/.local/share/quicquic-go-mp-arm-a0/toolchains/go1.26.11`, `linux`, `arm64` | `go1.27.4`, `/home/josh.guest/.local/share/quicquic-go-mp-arm-a0/toolchains/go1.27.4`, `linux`, `arm64` |
| `bin/go` SHA-256 | `2c77b9243b17c9d5ecd5983acbdeaee36d470a9b62a2952f1279c319cc9b97fb` | `59c65090beeda377c09007eb8fae1c6aadf0a7b551e65ee13d461092d29e8005` |
| `pkg/tool/linux_arm64/compile` SHA-256 | `fcd8ab38428db95acaa3e732570798c354ccbf8521394396acc29549c3e69d68` | `4070e0e743ba23672219a3687a1f9bfb489fa5c95bfb6584b4f33932339f92ef` |
| `src/internal/poll/fd_unix.go` SHA-256 | `689fb78bb32b8e810fa1dd2ded475a79574f24a8f40260af2d4a3273392bc2cc` | `675f74e8cbfc73170e08b43947c131706cd59e498d722555fe3b793618f5f162` |
| Local build-identity check (`GOTOOLCHAIN=local CGO_ENABLED=0 GOFLAGS=-buildvcs=false`) | Built ephemeral `example.com/a0probe`: `go version -m` reports `go1.26.11`, `GOOS=linux`, `GOARCH=arm64`, `GOARM64=v8.0`; ELF64 little-endian `EM_AARCH64` (`183`); executed natively (`a0-probe-ok`); tempdir removed | Built ephemeral `example.com/a0probe`: `go version -m` reports `go1.27.4`, `GOOS=linux`, `GOARCH=arm64`, `GOARM64=v8.0`; ELF64 little-endian `EM_AARCH64` (`183`); executed natively (`a0-probe-ok`); tempdir removed |

### Consumer interface contract for E1 and C1

`interop/multipath/native_qualification.py` currently requires `go` on `PATH` and selects toolchains via `GOTOOLCHAIN=go1.26.11` / `GOTOOLCHAIN=go1.27.4`. Inside `infra-garm-warm-linux-arm64`, default `PATH` intentionally contains no `go` binary and `/usr/local/go/bin/go` is `go1.27.0`. E1 and C1 consumers must:

1. Invoke the exact prepared binary (`/home/josh.guest/.local/share/quicquic-go-mp-arm-a0/toolchains/<pin>/bin/go`) with `GOTOOLCHAIN=local` (preventing toolchain auto-download or fallback to `/usr/local/go`).
2. Verify `GOVERSION`, `GOROOT`, `GOOS=linux`, `GOARCH=arm64`, and the `src/internal/poll/fd_unix.go` SHA-256 digest against the prepared distribution actually selected.
3. Account for `sudo`'s `env_reset` and `secure_path` (which exclude `/home/josh.guest/.local/share/...`) whenever any future authorized Q1/Q2 step launches a pre-built test binary under `sudo -n`.

## Required tool presence and read-only privilege/offload observations

### Installed tools and Debian/Ubuntu package versions

| Tool | Path | Reported version | Installed package version |
| --- | --- | --- | --- |
| `strace` | `/usr/bin/strace` | `strace -- version 6.8` | `strace` `6.8-0ubuntu2` |
| `sudo` | `/usr/bin/sudo` | (see package) | `sudo` `1.9.15p5-3ubuntu5.24.04.4` |
| `unshare` | `/usr/bin/unshare` | `unshare from util-linux 2.39.3` | `util-linux` `2.39.3-9ubuntu6.6` |
| `ip` | `/usr/sbin/ip` | `ip utility, iproute2-6.1.0, libbpf 1.3.0` | `iproute2` `6.1.0-1ubuntu6.4` |
| `nft` | `/usr/sbin/nft` | `nftables v1.0.9 (Old Doc Yak #3)` | `nftables` `1.0.9-1ubuntu0.1` |
| `ethtool` | `/usr/sbin/ethtool` | `ethtool version 6.7` | `ethtool` `1:6.7-1build1` |
| `python3` | `/usr/bin/python3` | `Python 3.12.3` | `python3` `3.12.3-0ubuntu2.1` |
| `git` | `/usr/bin/git` | (see package) | `git` `1:2.43.0-1ubuntu7.4` |
| `gcc` | `/usr/bin/gcc` | (see package) | `gcc` `4:13.2.0-7ubuntu1` |
| `docker` | `/usr/bin/docker` | `Docker version 29.1.3` | `docker.io` `29.1.3-0ubuntu3~24.04.2` |
| `curl`, `wget`, `sha256sum`, `tar` | `/usr/bin/*` | Present | Standard base utilities |
| `go` (global `PATH`) | Absent (intentional) | `/usr/local/go/bin/go` is `go1.27.0 linux/arm64` (unused) | Not modified; use A0 prepared prefix |

### Read-only privilege and capability status (for Q1 operational decision)

| Check (read-only) | Observed value | Implication for Q1 / Q2 |
| --- | --- | --- |
| Process capabilities (`/proc/self/status`) | `CapInh`/`CapPrm`/`CapEff`/`CapAmb`: `0000000000000000`; `CapBnd`: `000001ffffffffff`; `NoNewPrivs`: `0`; `Seccomp`: `0` | Unprivileged guest shell holds zero effective capabilities. |
| `kernel.yama.ptrace_scope` | `1` | Under Linux Yama mode `1` (restricted ptrace), a process may ptrace its eligible descendants or a process that explicitly declared it via `PR_SET_PTRACER` (or hold `CAP_SYS_PTRACE` in the target's user namespace), still subject to normal ptrace checks. `native_qualification.py` launches `strace -f` over its descendant test process, but `strace 6.8` presence does **not** prove `--seccomp-bpf` or `inject=sendmsg:error=EAGAIN` traversal on ARM64. |
| `kernel.unprivileged_userns_clone` | `1` | Kernel allows unprivileged user-namespace creation unless restricted by an LSM. Plain `unshare -n` (creating a network namespace without a new user namespace) requires `CAP_SYS_ADMIN` in the caller's current user namespace regardless of this sysctl; `native_qualification.py` invokes `sudo -n unshare -n`. |
| `kernel.apparmor_restrict_unprivileged_userns` | `1` | Ubuntu 24.04 AppArmor separately restricts unprivileged user-namespace creation (for example, `unshare -U -r -n` requires an AppArmor policy or privilege); this is distinct from the `CAP_SYS_ADMIN` requirement on plain `unshare -n`. |
| `sudo -n -l` (read-only policy inspection) | `(ALL) NOPASSWD: ALL` for `josh` (`Defaults: env_reset, mail_badpass, secure_path=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin:/snap/bin, use_pty`) | Live guest sudoers policy comes from Lima's effective resolved setting `.config.user.passwordlessSudo: true` (omitted from `lima.yaml` itself; rendered into generated `cloud-config.yaml` line 15 as `sudo: ALL=(ALL) NOPASSWD:ALL`), with `sudo -n -l` as the live-policy readback. **A0 did not execute `strace` injection, `unshare -n`, or `nft` rules.** Operational authorization to use tracing/namespaces/nftables on this shared VM remains a Q1 owner decision; actual traversal evidence belongs to Q2. |

### Read-only interface and offload status (carried to E1/Q1/Q2)

| Interface | State / addresses | Observed `ethtool -k` flags | Boundary |
| --- | --- | --- | --- |
| `eth0` | `UP`, `192.168.5.15/24`, `fe80::5055:55ff:feb8:57bb/64` | `tx-udp-segmentation: off [fixed]`, `generic-segmentation-offload: off [requested on]`, `generic-receive-offload: on`, `tx-checksumming: off`, `tx-udp_tnl-segmentation: off [fixed]`, `rx-udp-gro-forwarding: off` | Virtual NIC reports UDP GSO disabled (`[fixed]`). No hardware UDP offload claim follows. |
| `lo` | `UP`, `127.0.0.1/8`, `::1/128` | `tx-udp-segmentation: on`, `generic-segmentation-offload: on`, `generic-receive-offload: on`, `tx-checksumming: on` (`tx-checksum-ip-generic: on [fixed]`), `tx-udp_tnl-segmentation: off [fixed]`, `rx-udp-gro-forwarding: off` | Interface flags alone do **not** prove actual UDP socket `UDP_SEGMENT`/`UDP_GRO` engagement or delivered datagrams; socket witnesses belong to E1/Q1/Q2. |

## Reproducible preparation and verification runbook

### 1. Verify native venue identity (read-only, run from macOS host)

```bash
set -euo pipefail
export LIMA_HOME=/Volumes/infra-2TB/infra/lima

# Confirm host config digests and Running vz/aarch64 instance
limactl list infra-garm-warm-linux-arm64 --json | python3 -c '
import json, sys
vm = json.load(sys.stdin)
assert vm["name"] == "infra-garm-warm-linux-arm64", vm["name"]
assert vm["status"] == "Running", vm["status"]
assert vm["vmType"] == "vz" and vm["arch"] == "aarch64", (vm["vmType"], vm["arch"])
assert vm["cpus"] == 12, vm["cpus"]
print("Lima VM verified:", vm["name"], vm["vmType"], vm["arch"], vm["cpus"], "vCPUs")
'
printf '%s  %s\n%s  %s\n' \
  dc617e1e1f46434aaffade7c55637a1a3e65aafd8bebd3319942441c055755ad "${LIMA_HOME}/infra-garm-warm-linux-arm64/lima.yaml" \
  0f9a1499399b1a362533944e66a8799492a4039736808ce2869d86feee8a6cf0 "${LIMA_HOME}/infra-garm-warm-linux-arm64/cloud-config.yaml" \
  | sha256sum -c -

# Confirm native guest architecture, live image/OS/kernel identity, CPUs, and non-LinuxKit identity
limactl shell infra-garm-warm-linux-arm64 -- bash -lc '
set -euo pipefail
test "$(uname -s)" = "Linux"
test "$(uname -m)" = "aarch64"
case "$(uname -r)" in
  *linuxkit*) echo "ERROR: LinuxKit kernel is Docker Desktop, not the Lima Ubuntu guest" >&2; exit 1 ;;
esac
test "$(dpkg --print-architecture)" = "arm64"
test "$(getconf LONG_BIT)" = "64"
python3 -c "import sys; assert sys.byteorder == \"little\""

check_live_identity() {
  local label="$1" actual="$2" expected="$3"
  if [ "$actual" != "$expected" ]; then
    echo "ERROR: live guest drift in ${label}: got \"${actual}\", expected \"${expected}\" (re-assess venue applicability before reusing A0 evidence)" >&2
    exit 1
  fi
}

check_live_identity "uname -r" "$(uname -r)" "6.8.0-142-generic"
os_pretty="$(. /etc/os-release && printf "%s" "$PRETTY_NAME")"
check_live_identity "/etc/os-release PRETTY_NAME" "$os_pretty" "Ubuntu 24.04.4 LTS"
cloud_serial="$(awk -F": *" '\''$1 == "serial" { print $2; exit }'\'' /etc/cloud/build.info)"
check_live_identity "/etc/cloud/build.info serial" "$cloud_serial" "20260814"
kernel_pkg_state="$(dpkg-query -W -f='\''${db:Status-Status} ${Version}'\'' "linux-image-$(uname -r)")"
check_live_identity "linux-image-$(uname -r) package state/version" "$kernel_pkg_state" "installed 6.8.0-142.142"

online_cpus="$(cat /sys/devices/system/cpu/online)"
allowed_cpus="$(awk -F":\t" '\''$1 == "Cpus_allowed_list" { print $2; exit }'\'' /proc/self/status)"
affinity_cpus="$(python3 -c "import os; print(\",\".join(map(str, sorted(os.sched_getaffinity(0)))))")"
check_live_identity "online CPUs" "$online_cpus" "0-11"
check_live_identity "session Cpus_allowed_list" "$allowed_cpus" "0-11"
check_live_identity "session sched_getaffinity" "$affinity_cpus" "0,1,2,3,4,5,6,7,8,9,10,11"
echo "Guest verified: ${os_pretty}, kernel $(uname -r) (${kernel_pkg_state}), cloud serial ${cloud_serial}, arch $(uname -m), online CPUs ${online_cpus}, session CPUs ${allowed_cpus}"
'
```

### 2. Prepare isolated Go `1.26.11` and `1.27.4` toolchains (idempotent only when absent)

Run only with owner authorization for task-owned installation inside `infra-garm-warm-linux-arm64`:

```bash
LIMA_HOME=/Volumes/infra-2TB/infra/lima limactl shell infra-garm-warm-linux-arm64 -- bash -lc '
set -euo pipefail
test "$HOME" = /home/josh.guest
PREFIX="$HOME/.local/share/quicquic-go-mp-arm-a0/toolchains"
mkdir -p "$PREFIX"

install_pin() {
  local ver="$1" sha="$2"
  local dest="${PREFIX}/${ver}"
  if [ -e "$dest" ]; then
    echo "already present: $dest"
    return 0
  fi
  local tmpdir
  tmpdir="$(mktemp -d)"
  (
    trap "rm -rf \"${tmpdir}\"" EXIT
    curl --fail --silent --show-error --location \
      "https://go.dev/dl/${ver}.linux-arm64.tar.gz" -o "${tmpdir}/${ver}.tar.gz"
    printf "%s  %s\n" "$sha" "${tmpdir}/${ver}.tar.gz" | sha256sum -c -
    mkdir -p "${tmpdir}/extract"
    tar -C "${tmpdir}/extract" -xzf "${tmpdir}/${ver}.tar.gz"
    mv "${tmpdir}/extract/go" "$dest"
  )
}

install_pin go1.26.11 6c2f29b458b5add0835f18b776f69c8881a6d88428f1484a6da55755e620757e
install_pin go1.27.4  3392582988a273a87ab5043ee1b2c9c17a2c3c00580bf9326c47a2e0aaaeac92
'
```

### 3. Verify prepared toolchains, build identities, hygiene, and read-only prerequisites

Confines all Go cache and config writes to an ephemeral scratch directory removed on exit, rejects wrong architecture, wrong `GOVERSION`, wrong `GOROOT`, missing compiler, checksum mismatch, wrong ELF target, or global `PATH` / `/usr/local/go` drift, and reports each optional read-only Q1 privilege/offload observation independently (recording unavailable entries without aborting the checklist):

```bash
LIMA_HOME=/Volumes/infra-2TB/infra/lima limactl shell infra-garm-warm-linux-arm64 -- bash -lc '
set -euo pipefail
test "$HOME" = /home/josh.guest
PREFIX="$HOME/.local/share/quicquic-go-mp-arm-a0/toolchains"
SCRATCH="$(mktemp -d)"
trap '\''rm -rf "$SCRATCH"'\'' EXIT
export GOCACHE="${SCRATCH}/gocache"
export XDG_CONFIG_HOME="${SCRATCH}/xdg-config"
export GOTELEMETRY=off

check_pin() {
  local ver="$1" bin_sha="$2" compile_sha="$3" poll_sha="$4"
  local goroot="${PREFIX}/${ver}"
  local gobin="${goroot}/bin/go"
  test -x "$gobin"
  printf "%s  %s\n%s  %s\n%s  %s\n" \
    "$bin_sha"     "${goroot}/bin/go" \
    "$compile_sha" "${goroot}/pkg/tool/linux_arm64/compile" \
    "$poll_sha"    "${goroot}/src/internal/poll/fd_unix.go" | sha256sum -c -
  test "$(GOTOOLCHAIN=local "$gobin" version)" = "go version ${ver} linux/arm64"
  test "$(GOTOOLCHAIN=local "$gobin" env GOVERSION)" = "$ver"
  test "$(GOTOOLCHAIN=local "$gobin" env GOROOT)" = "$goroot"
  test "$(GOTOOLCHAIN=local "$gobin" env GOOS)" = "linux"
  test "$(GOTOOLCHAIN=local "$gobin" env GOARCH)" = "arm64"

  # Ephemeral native build-identity check inside SCRATCH (cleaned up on EXIT)
  local probe_dir="${SCRATCH}/probe-${ver}"
  mkdir -p "$probe_dir"
  cat > "${probe_dir}/go.mod" <<EOF
module example.com/a0probe

go 1.26
EOF
  cat > "${probe_dir}/main.go" <<EOF
package main

import "fmt"

func main() {
	fmt.Println("a0-probe-ok")
}
EOF
  (
    cd "$probe_dir"
    GOTOOLCHAIN=local CGO_ENABLED=0 GOFLAGS=-buildvcs=false "$gobin" build -o "${probe_dir}/a0probe" .
  )
  test "$("${probe_dir}/a0probe")" = "a0-probe-ok"
  GOTOOLCHAIN=local "$gobin" version -m "${probe_dir}/a0probe" | grep ": ${ver}$" >/dev/null
  python3 -c "
import struct, sys
magic, ei_class, ei_data, _, e_machine = struct.unpack_from(\"<4sBB10xHH\", open(sys.argv[1], \"rb\").read(64), 0)
assert magic == b\"\\x7fELF\" and ei_class == 2 and ei_data == 1 and e_machine == 183, (magic, ei_class, ei_data, e_machine)
" "${probe_dir}/a0probe"
}

check_pin go1.26.11 \
  2c77b9243b17c9d5ecd5983acbdeaee36d470a9b62a2952f1279c319cc9b97fb \
  fcd8ab38428db95acaa3e732570798c354ccbf8521394396acc29549c3e69d68 \
  689fb78bb32b8e810fa1dd2ded475a79574f24a8f40260af2d4a3273392bc2cc

check_pin go1.27.4 \
  59c65090beeda377c09007eb8fae1c6aadf0a7b551e65ee13d461092d29e8005 \
  4070e0e743ba23672219a3687a1f9bfb489fa5c95bfb6584b4f33932339f92ef \
  675f74e8cbfc73170e08b43947c131706cd59e498d722555fe3b793618f5f162

# Verify global PATH, /usr/local/go, and required tool presence (completion-gating)
if command -v go >/dev/null 2>&1; then
  echo "ERROR: unexpected go on global PATH: $(command -v go)" >&2
  exit 1
fi
test "$(GOTOOLCHAIN=local /usr/local/go/bin/go version)" = "go version go1.27.0 linux/arm64"
for t in strace sudo unshare ip nft ethtool python3; do
  command -v "$t" >/dev/null
done

# Optional read-only Q1 privilege, capability, and offload observations (never fail A0 if unavailable)
read_sysctl_opt() {
  local path="$1" val
  if val="$(cat "$path" 2>/dev/null)"; then
    printf "%s=%s\n" "$path" "$val"
  else
    printf "%s=unavailable\n" "$path"
  fi
}

read_ethtool_opt() {
  local iface="$1" out
  if out="$(ethtool -k "$iface" 2>&1)"; then
    printf "ethtool[%s]:\n" "$iface"
    printf "%s\n" "$out" | grep -E "udp-segmentation|generic-segmentation|generic-receive|tx-checksumming|rx-udp-gro-forwarding" || printf "  (no matching offload lines)\n"
  else
    printf "ethtool[%s]=unavailable (%s)\n" "$iface" "$out"
  fi
}

if ! grep -E "^(Cap|NoNewPrivs|Seccomp)" /proc/self/status; then
  echo "/proc/self/status capability fields=unavailable"
fi
read_sysctl_opt /proc/sys/kernel/yama/ptrace_scope
read_sysctl_opt /proc/sys/kernel/unprivileged_userns_clone
read_sysctl_opt /proc/sys/kernel/apparmor_restrict_unprivileged_userns
sudo_rc=0
sudo -n -l || sudo_rc=$?
if [ "$sudo_rc" -ne 0 ]; then
  echo "sudo -n -l=unavailable (exit=${sudo_rc})"
fi
read_ethtool_opt eth0
read_ethtool_opt lo
echo "A0 verification checklist passed"
'
```

## Finite A0 readiness checklist

| Requirement | Gate type | Observed result |
| --- | --- | --- |
| Guest reachable and native `vz` / `aarch64` / 64-bit little-endian (distinct from `7.0.14-linuxkit`) | Completion-gating | **Pass** — `infra-garm-warm-linux-arm64`, Ubuntu `24.04.4 LTS`, kernel `6.8.0-142-generic` |
| Image/config/kernel identity recorded without equating floating URL to reproducible digest | Completion-gating | **Pass** — `lima.yaml` and `cloud-config.yaml` SHA-256 recorded; unpinned URL, cached `20260814` base digest, and live `6.8.0-142.142` kernel recorded separately |
| Isolated Go `1.26.11` (`linux/arm64`) verified by official SHA-256, `GOTOOLCHAIN=local` version/GOROOT, poller digest, and native ELF64 `EM_AARCH64` build check | Completion-gating | **Pass** — `/home/josh.guest/.local/share/quicquic-go-mp-arm-a0/toolchains/go1.26.11` |
| Isolated Go `1.27.4` (`linux/arm64`) verified by official SHA-256, `GOTOOLCHAIN=local` version/GOROOT, poller digest, and native ELF64 `EM_AARCH64` build check | Completion-gating | **Pass** — `/home/josh.guest/.local/share/quicquic-go-mp-arm-a0/toolchains/go1.27.4` |
| Available guest and session CPU IDs recorded for C1 role placement | Completion-gating | **Pass** — guest-wide online `0-11` (`12` vCPUs, NUMA node 0) and invoking-session `Cpus_allowed_list` / `os.sched_getaffinity(0)` `0-11` |
| Required tool presence (`strace`, `sudo`, `unshare`, `ip`, `nft`, `ethtool`, `python3`) recorded | Completion-gating | **Pass** — all present with package versions recorded |
| Guest hygiene preserved (no global `PATH`, `/usr/local/go`, apt, Lima config, or runner mutation) | Completion-gating | **Pass** — `go` absent from `PATH`, `/usr/local/go/bin/go` still `go1.27.0`, `lima.yaml` unchanged |
| Owner authorization for `strace` injection, `unshare -n`, and `nftables` execution | Q1 prerequisite (non-blocking for A0) | **Recorded for Q1** — tool presence and `sudo -n -l` policy observed read-only; no privileged operation executed |
| Actual UDP socket GSO/GRO offload engagement on `lo` / `eth0` | E1/Q1/Q2 evidence (non-blocking for A0) | **Recorded for E1/Q1/Q2** — `ethtool -k` flags observed read-only; no socket engagement claimed |
| Docker builder verification and availability | Owned by P1 (non-blocking for A0) | **Out of scope** — P1 completed in [PR #1613](https://github.com/GridCastIO/quicquic-go/pull/1613) |
