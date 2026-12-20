#!/usr/bin/env python3
"""R18 ordinary-peer cost: a missing or misaccounted case is a failed claim, not a product result."""

import argparse
import contextlib
from dataclasses import dataclass
import json
import hashlib
import math
import resource
import signal
import sys
import os
from pathlib import Path
import platform
import plistlib
import re
import shutil
import statistics
import struct
import subprocess
import tempfile
import time
from typing import Optional

import candidate_binding
import native_darwin

GO_VERSION = "go1.27.4"
ROUNDS = 3
WARMUP_S = 10
WINDOW_S = 60
SETUP_S = 5
BASE_SEED = 1038
DISABLE_GSO = {"QUIC_GO_DISABLE_GSO": "true"}
CELLS = {
    "stream-gso-on": {"env": {}},
    "stream-gso-off": {"env": DISABLE_GSO},
    "datagram-batch-on": {"env": {}},
    "datagram-batch-off": {"env": DISABLE_GSO},
    "mixed-bulk": {"env": {}},
    "stateless-pressure": {"env": {}},
}
# The native Darwin arm64 profile's workloads. Darwin has no wire GSO, and QUIC_GO_DISABLE_GSO
# does not change its sends, so acceleration arms would repeat one wiring.
NATIVE_CELLS = {
    "stream": {"env": {}},
    "datagram": {"env": {}},
    "mixed-bulk": {"env": {}},
    "stateless-pressure": {"env": {}},
}
LINUX, LINUX_ARM64, DARWIN = "linux-amd64", "linux-arm64", "darwin-arm64"
ARM64_TOOLCHAIN_PREFIX = Path("/home/josh.guest/.local/share/quicquic-go-mp-arm-a0/toolchains")
# Exact A0 prepared Linux ARM64 toolchain pins and digests
# (docs/audits/2026-11-30-linux-arm64-a0-venue-receipt.md).
A0_ARM64_TOOLCHAINS = {
    "go1.26.11": {
        "goroot": str(ARM64_TOOLCHAIN_PREFIX / "go1.26.11"),
        "go_bin": str(ARM64_TOOLCHAIN_PREFIX / "go1.26.11" / "bin" / "go"),
        "go_bin_sha256": "2c77b9243b17c9d5ecd5983acbdeaee36d470a9b62a2952f1279c319cc9b97fb",
        "compile_sha256": "fcd8ab38428db95acaa3e732570798c354ccbf8521394396acc29549c3e69d68",
        "poll_fd_unix_sha256": "689fb78bb32b8e810fa1dd2ded475a79574f24a8f40260af2d4a3273392bc2cc",
    },
    "go1.27.4": {
        "goroot": str(ARM64_TOOLCHAIN_PREFIX / "go1.27.4"),
        "go_bin": str(ARM64_TOOLCHAIN_PREFIX / "go1.27.4" / "bin" / "go"),
        "go_bin_sha256": "59c65090beeda377c09007eb8fae1c6aadf0a7b551e65ee13d461092d29e8005",
        "compile_sha256": "4070e0e743ba23672219a3687a1f9bfb489fa5c95bfb6584b4f33932339f92ef",
        "poll_fd_unix_sha256": "675f74e8cbfc73170e08b43947c131706cd59e498d722555fe3b793618f5f162",
    },
}
PREPARED_GO_VERSIONS = tuple(A0_ARM64_TOOLCHAINS)
A0_VENUE_PACKAGES = {
    "python3": "installed 3.12.3-0ubuntu2.1",
    "git": "installed 1:2.43.0-1ubuntu7.4",
    "util-linux": "installed 2.39.3-9ubuntu6.6",
    "iproute2": "installed 6.1.0-1ubuntu6.4",
    "gcc": "installed 4:13.2.0-7ubuntu1",
    "strace": "installed 6.8-0ubuntu2",
    "sudo": "installed 1.9.15p5-3ubuntu5.24.04.4",
    "nftables": "installed 1.0.9-1ubuntu0.1",
    "ethtool": "installed 1:6.7-1build1",
    "docker.io": "installed 29.1.3-0ubuntu3~24.04.2",
}
A0_VENUE_IDENTITY = {
    "kernel_release": "6.8.0-142-generic",
    "kernel_package": "installed 6.8.0-142.142",
    "os_pretty_name": "Ubuntu 24.04.4 LTS",
    "cloud_image_serial": "20260814",
    "available_cpus": list(range(12)),
    "packages": A0_VENUE_PACKAGES,
    "lima_yaml_sha256": "dc617e1e1f46434aaffade7c55637a1a3e65aafd8bebd3319942441c055755ad",
    "cloud_config_yaml_sha256": "0f9a1499399b1a362533944e66a8799492a4039736808ce2869d86feee8a6cf0",
}
ARM64_BIND_METHOD = "a0-rebuild-from-candidate/v1"
ARM64_SERVER_CPUS, ARM64_CLIENT_CPUS = "0-3", "4-7"
PROC_ROOT = Path("/proc")
ELF_MACHINES = {LINUX: 62, LINUX_ARM64: 183}
# The collectors of the C1 metrics, as the Go producers name them. Readback admits no other
# source for these fields; consumers that add metrics pin their own producers' sources.
CPU_SOURCE = "getrusage(RUSAGE_SELF) user+system time, window end minus start"
LOST_SOURCE = "ConnectionStats().PacketsLost (recovery v1)"
USEFUL_SOURCE = "receiver-counted application bytes in the window, every flow"
# A platform profile owns its inventory, host tuple, RSS unit and collectors, and what it can claim.
# linux-amd64, linux-arm64 and darwin-arm64 all admit multipath publicly.
PROFILES = {
    LINUX: {"host": ("Linux", "x86_64"), "identity": ("linux", "amd64"), "cells": CELLS, "rss_unit": "kB",
            "sources": {"self_cpu": CPU_SOURCE, "peak_rss": "/proc/self/status VmHWM",
                        "packets_lost_metric": LOST_SOURCE, "useful_bytes": USEFUL_SOURCE},
            "gso": True, "negotiated_multipath": True},
    LINUX_ARM64: {"host": ("Linux", "aarch64"), "identity": ("linux", "arm64"), "cells": CELLS, "rss_unit": "kB",
                  "sources": {"self_cpu": CPU_SOURCE, "peak_rss": "/proc/self/status VmHWM",
                              "packets_lost_metric": LOST_SOURCE, "useful_bytes": USEFUL_SOURCE},
                  "gso": True, "negotiated_multipath": True},
    DARWIN: {"host": ("Darwin", "arm64"), "identity": ("darwin", "arm64"), "cells": NATIVE_CELLS, "rss_unit": "bytes",
             "sources": {"self_cpu": CPU_SOURCE, "peak_rss": "getrusage(RUSAGE_SELF).ru_maxrss",
                         "packets_lost_metric": LOST_SOURCE, "useful_bytes": USEFUL_SOURCE},
             "gso": False, "negotiated_multipath": True},
}
RSS_SCALE = {"kB": 1024, "bytes": 1}
NATIVE_NOT_JUDGED = ("native observations are semantic smoke records; Linux thresholds and foreign-CPU "
                     "arithmetic do not transfer, and Q1 selects any comparative protocol")
ARM64_NOT_JUDGED = ("linux-arm64 diagnostic observations carry no inline campaign verdict; "
                    "Q1 binds the paired comparison procedure")
HOST_CORE_ATTRIBUTION_UNTRACED = ("untraced: guest vCPU IDs do not identify host performance/efficiency cores; "
                                  "the host owns P/E-core placement")


def is_linux(platform_profile):
    return platform_profile in (LINUX, LINUX_ARM64)
# The Reno thresholds judge Reno pairs and the historical BBR stateless-pressure diagnostic.
# A newly matched BBR workload reports its ratios as observations, not as a verdict.
BBR_NOT_JUDGED = ("BBR smoke/diagnostic ratios are observations; the accepted thresholds are Reno's, "
                  "and only the historical stateless-pressure BBR diagnostic keeps their verdict")
# MP-MAC C2's negotiated lifecycle-memory record: three phase samples of one connection,
# in order, from public interfaces only. The retired sample's path state is exactly the
# qualifying state the run names, retained or closed; Q1 binds one for both sides of a
# comparison. Backup and retirement compare with this connection's negotiated idle.
LIFECYCLE = "lifecycle-memory"
# Both role records carry this format; readback admits no other revision.
LIFECYCLE_FORMAT = "mp-mac-c2-lifecycle-memory/1"
PATH_ID_LIMIT = 2**32  # the producer's uint32 path and wire IDs
LIFECYCLE_PHASES = ("negotiated-idle", "validated-backup", "retired")
LIFECYCLE_RETIRED = ("retained", "closed")
LIFECYCLE_TIMEOUT_S = 30
LIFECYCLE_BOUNDARIES = {
    "go_heap_live": "Go heap marked live by a forced runtime.GC() in the client role at the phase; not resident memory",
    "peak_rss": "the client role's lifetime peak RSS when the phase was sampled; never memory held at that phase",
    "transport_detachment": "Conn.WaitTransportDetachedV1 for the retired path's transport; not a grant join",
    "grant_joins": "Transport.WaitMultipathIOStoppedV1 after Transport.Close, per transport; not a detachment",
}
# The method and interface labels the Go roles record. The forced-GC heap method must be
# the same on every sample, so that both sides of a comparison read one quantity.
LIFECYCLE_BOUNDARY_SOURCES = {
    "go_heap_live": "runtime/metrics /gc/heap/live:bytes after a forced runtime.GC()",
    "transport_detachment": "Conn.WaitTransportDetachedV1",
    "grant_joins": "Transport.WaitMultipathIOStoppedV1 after Transport.Close",
}
LIFECYCLE_NOT_JUDGED = ("lifecycle memory records are readiness observations; Q1 binds any comparison, "
                        "its qualifying retirement state and its thresholds")
SUDO = "/usr/bin/sudo"
SAMPLER_WRAPPER = "/usr/local/libexec/quicquic-powermetrics"  # the owner's root-owned install
# The bounded wait for the sampler to exit once its standard input closes. It covers the
# wrapper's own grace before it kills powermetrics.
SAMPLER_STOP_S = 5
# Allowance for the driver's own launch/stop timing around the sampler's elapsed sum.
SAMPLER_SLACK_S = 0.05
HOST_STATUSES = ("observed", "unavailable", "inconclusive")
CONTROL, OPTED_IN = "unregistered", "opted-in"
# Accepted product thresholds, section "Accepted product thresholds" of the Reno plan.
GOODPUT_FLOOR = 0.95
CPU_CEILING = 1.10
LATENCY_FACTOR = 1.10
LATENCY_ALLOWANCE_US = 1000.0
# "Bounded memory" operationalized before data: the high-water mark may not keep climbing.
MEMORY_GROWTH_CEILING = 1.10
# Foreign CPU, as a share of one core, that flags an observation. Decided before data
# from the #742 rule of 0.3 CPU-seconds per 10 s, at a looser share for a longer run.
FOREIGN_SHARE_LIMIT = 0.05
MAX_RERUN_PAIRS = 3
QUIET_WAIT_LIMIT_S = 7200
SERVER_CPUS, CLIENT_CPUS = "8-11", "12-15"
FIXTURE_CPUS = list(range(8, 16)) + list(range(24, 32))
HOST_BUSY_PATTERN = "[R]unner.Worker|[t]ransfer.test|qemu.*guest=[i]nfra-garm|[n]ativerig"
QUIET_BUSY_SHARE = 0.05
SERVER_ADDRESS = "127.0.0.1:47438"
METRIC_BOUNDARIES = {
    "application_send_call": "elapsed Stream.Write / SendDatagram call time; neither native return nor peer delivery",
    "control": "application echo round trip",
    "cpu_profile": "sampled CPU across the entire role process, including setup, warmup and cleanup; not window CPU",
    "useful_bytes": "receiver-counted application content within the measurement window",
    "self_cpu": "each role's own getrusage user+system time over the window; per process, not host CPU",
    "host_activity": "optional native powermetrics cluster activity over the sampler's lifetime; never a quiet-host verdict",
}


def schedule_cells(cells=None):
    """The campaign's cells: the whole inventory, or the named subset of it that an
    affected-cell revalidation reruns."""
    inventory = list(CELLS)
    if cells is None:
        return inventory
    if not cells or any(cell not in inventory for cell in cells):
        raise ValueError(f"revalidation cells {cells} are not in the inventory")
    return [cell for cell in inventory if cell in cells]


def schedule(cells=None):
    """The fixed (cell, round, profile, seed) instances. A pair shares its seed, and a
    revalidated cell keeps its seeds."""
    instances = []
    for index, cell in enumerate(CELLS):
        if cell not in schedule_cells(cells):
            continue
        for round_ in range(ROUNDS):
            order = (CONTROL, OPTED_IN) if round_ % 2 == 0 else (OPTED_IN, CONTROL)
            seed = BASE_SEED + 100 * index + round_
            instances += [(cell, round_, profile, seed) for profile in order]
    return instances


def flows(record, label):
    return [flow for flow in record["client"]["flows"] if flow["label"] == label]


def check_metric(name, metric, unit):
    """A metric names its unit and producer; an unavailable metric has no value, not zero."""
    if (not isinstance(metric, dict) or metric.get("unit") != unit
            or not isinstance(metric.get("source"), str) or not metric["source"]):
        raise ValueError(f"{name}: metric needs unit {unit} and a source")
    value, available = metric.get("value"), metric.get("available")
    if available is True:
        if type(value) is not int or value < 0:
            raise ValueError(f"{name}: available metric needs a nonnegative integer value")
    elif available is False:
        if value is not None or not metric.get("reason"):
            raise ValueError(f"{name}: unavailable metric needs no value and a reason")
    else:
        raise ValueError(f"{name}: metric availability is not stated")
    return value


def check_source(name, metric, platform_profile, field):
    """A C1 metric names its platform profile's collector, available or not."""
    expected = PROFILES[platform_profile]["sources"][field]
    if metric["source"] != expected:
        raise ValueError(f"{name}: source must be {expected!r} on {platform_profile}, not {metric['source']!r}")


def check_rss(name, metric, platform_profile):
    """A peak-RSS reading from the platform's collector in its unit, with its normalized bytes."""
    unit = PROFILES[platform_profile]["rss_unit"]
    if not isinstance(metric, dict) or metric.get("unit") != unit:
        raise ValueError(f"{name}: RSS unit must be {unit} on {platform_profile}")
    value = check_metric(name, metric, unit)
    check_source(name, metric, platform_profile, "peak_rss")
    if value is None or metric.get("bytes") != value * RSS_SCALE[unit]:
        raise ValueError(f"{name}: RSS bytes do not normalize the raw {unit} reading")
    return value


def check_identity(record, platform_profile):
    goos, goarch = PROFILES[platform_profile]["identity"]
    expected = {"profile": platform_profile, "goos": goos, "goarch": goarch}
    for role in ("server", "client"):
        if record[role].get("platform") != expected:
            raise ValueError(f"{role}: native identity {record[role].get('platform')} is not {expected}")


def check_loss(connection, platform_profile):
    metric = connection.get("packets_lost_metric") if isinstance(connection, dict) else None
    lost = check_metric("packets_lost_metric", metric, "packets")
    check_source("packets_lost_metric", metric, platform_profile, "packets_lost_metric")
    if lost is None or metric.get("bytes") is not None or metric.get("reason", "") != "":
        raise ValueError("packets lost must be an observed count")
    return lost


def check_metrics(record, platform_profile, controller):
    server, client = record["server"], record["client"]
    for role in (server, client):
        cpu = check_metric("self_cpu", role.get("self_cpu"), "ns")
        check_source("self_cpu", role["self_cpu"], platform_profile, "self_cpu")
        seconds = role.get("window_cpu_s")
        # The producer marks only a negative CPU interval unavailable, and window_cpu_s is a
        # required reading of that same interval, so the window has no CPU evidence.
        if cpu is None:
            raise ValueError(f"self_cpu is unavailable ({role['self_cpu']['reason']}); the window has no CPU evidence")
        # One reading, two representations: Go's Duration.Seconds() of the same nanoseconds.
        if type(seconds) not in (int, float) or not math.isclose(seconds, cpu / 1e9, rel_tol=1e-12, abs_tol=1e-9):
            raise ValueError("self_cpu metric does not match window_cpu_s")
    for field in ("peak_rss_at_sample", "peak_rss_end"):
        check_rss(field, server.get(field), platform_profile)
    if is_linux(platform_profile):
        for legacy, field in (("rss_kb_at_20s", "peak_rss_at_sample"), ("rss_kb_end", "peak_rss_end")):
            if server.get(legacy) != server[field]["value"]:
                raise ValueError(f"{legacy}: RSS alias does not match its {field} reading")
    # One server observation per dial, regardless of accept order or useful delivery.
    background = 0
    if record["cell"] == "mixed-bulk":
        background = 2 if record["profile"] == CONTROL else 1
    connections = server.get("connections")
    if not isinstance(connections, list) or len(connections) != 1 + background:
        raise ValueError("server connections do not cover the workload")
    labels = [row.get("label") for row in connections if isinstance(row, dict)]
    if labels.count("ordinary") != 1 or labels.count("background") != background:
        raise ValueError("server connections do not match the expected ordinary and background flows")
    for connection in connections:
        negotiated = record["profile"] == OPTED_IN and connection["label"] == "background"
        if connection.get("multipath_negotiated") is not negotiated:
            raise ValueError("server connections must record multipath_negotiated consistently with their role")
        lost = check_loss(connection, platform_profile)
        if connection.get("controller") != controller:
            raise ValueError("a server connection ran another controller")
        if type(connection.get("packets_lost")) is not int or connection["packets_lost"] != lost:
            raise ValueError(f"{controller} packets lost must match the observed count")
    delivered = check_metric("useful_bytes", client.get("useful_bytes"), "bytes")
    check_source("useful_bytes", client["useful_bytes"], platform_profile, "useful_bytes")
    if delivered != sum(flow["useful_bytes"] for flow in client["flows"]):
        raise ValueError("useful bytes metric does not match the flows")


def check_observation(record, expected_go=GO_VERSION):
    cell, profile = record["cell"], record["profile"]
    server, client = record["server"], record["client"]
    controller = record.get("controller", "reno")
    platform_profile = record.get("platform_profile")
    if platform_profile not in PROFILES:
        raise ValueError(f"{cell}: unknown platform profile {platform_profile}")
    cells = PROFILES[platform_profile]["cells"]
    if cell not in cells:
        raise ValueError(f"{cell}: not in the {platform_profile} inventory")
    if controller not in ("reno", "bbrv3") or any(
            role.get("controller", "reno") != controller for role in (server, client)):
        raise ValueError(f"{cell}: controller does not match both roles")
    check_identity(record, platform_profile)
    check_metrics(record, platform_profile, controller)
    if server["application_send_call_boundary"] != METRIC_BOUNDARIES["application_send_call"]:
        raise ValueError(f"{cell}: application send-call metric boundary mismatch")
    if client["go"] != expected_go:
        raise ValueError(f"{cell}: client toolchain {client['go']}")
    if server["go"] != expected_go:
        raise ValueError(f"{cell}: toolchain {server['go']}")
    if server["granted"] != (profile == OPTED_IN):
        raise ValueError(f"{cell}/{profile}: grant does not match the profile")
    if profile == OPTED_IN and not server["joined"]:
        raise ValueError(f"{cell}: write authority did not join")
    if server["gso_capable"] != (PROFILES[platform_profile]["gso"] and not cells[cell]["env"]):
        raise ValueError(f"{cell}: acceleration does not match the cell")
    if profile not in (CONTROL, OPTED_IN):
        raise ValueError(f"unknown profile {profile}")
    negotiated = PROFILES[platform_profile]["negotiated_multipath"]
    if profile == OPTED_IN and not negotiated:
        raise ValueError(f"{cell}/{profile}: {platform_profile} does not admit public multipath grants or negotiation")
    if server.get("multipath_advertised") != (negotiated and profile == OPTED_IN):
        raise ValueError(f"{cell}/{profile}: multipath advertisement does not match the platform profile")
    if not negotiated:
        if any(flow.get("multipath_negotiated") is not False for flow in client["flows"]):
            raise ValueError(f"{cell}/{profile}: {platform_profile} client flows must record multipath_negotiated false")
    closes = client["flows"] + server["connections"]
    if profile == CONTROL and (server["write_errors"] or any(
            item["timeout_close"] or item["close_cause"] for item in closes)):
        raise ValueError(f"{cell}: failed control observation is invalid comparator evidence")
    legacy = ("rss_kb_at_20s", "rss_kb_end")
    if is_linux(platform_profile):
        fields = ("window_cpu_s", *legacy)
    else:
        if any(field in server for field in legacy):
            raise ValueError(f"{cell}: native records carry no Linux VmHWM counters")
        if record.get("host_activity", {}).get("status") not in HOST_STATUSES:
            raise ValueError(f"{cell}: host activity must be observed, unavailable or inconclusive")
        fields = ("window_cpu_s",)
    for field in fields:
        if not math.isfinite(server[field]) or server[field] <= 0:
            raise ValueError(f"{cell}: invalid {field}")
    for flow in client["flows"]:
        if len(flow["series"]) != WINDOW_S:
            raise ValueError(f"{cell}: {flow['label']} has {len(flow['series'])} seconds")
        if any(type(value) is not int or value < 0 for value in flow["series"]):
            raise ValueError(f"{cell}: invalid useful-byte series")
        if sum(flow["series"]) != flow["useful_bytes"]:
            raise ValueError(f"{cell}: {flow['label']} useful bytes do not match its series")
    ordinary = flows(record, "ordinary")
    if len(ordinary) != 1:
        raise ValueError(f"{cell}: {len(ordinary)} ordinary flows")
    if not ordinary[0]["control"] or not ordinary[0]["control"]["count"]:
        raise ValueError(f"{cell}: no control samples")
    if not server["application_send_call"].get("ordinary", {}).get("count"):
        raise ValueError(f"{cell}: no application send-call samples")
    for metric in (ordinary[0]["control"], server["application_send_call"]["ordinary"]):
        if not math.isfinite(metric["p99_us"]) or metric["p99_us"] < 0:
            raise ValueError(f"{cell}: invalid latency")
    if ordinary[0]["useful_bytes"] <= 0:
        raise ValueError(f"{cell}: no useful delivery")
    if cell == "mixed-bulk":
        check_mixed(record)
    elif len(client["flows"]) != 1:
        raise ValueError(f"{cell}: unexpected background flow")
    if cell == "stateless-pressure" and not client["flood"]["sent"]:
        raise ValueError(f"{cell}: no pressure applied")


def check_mixed(record):
    background = flows(record, "background")
    if record["profile"] == CONTROL:
        if len(background) != 2:
            raise ValueError("mixed-bulk control needs two independent connections")
        return
    if len(background) != 1 or not background[0].get("multipath_negotiated") or background[0].get("paths") != ["live", "live"]:
        raise ValueError("mixed-bulk opted-in needs one negotiated two-path connection")


def same(actual, expected):
    """Equality that keeps JSON types apart: true is not 1, and 0 is not false."""
    if type(actual) is not type(expected):
        return False
    if isinstance(expected, dict):
        return actual.keys() == expected.keys() and all(same(actual[key], expected[key]) for key in expected)
    if isinstance(expected, list):
        return len(actual) == len(expected) and all(same(a, e) for a, e in zip(actual, expected))
    return actual == expected


LIFECYCLE_STATE_FIELDS = {"wire_id": int, "tuple_generation": int, "lifecycle": str, "local_use": str,
                          "primary": bool, "validated": bool}


def check_path_state(name, state):
    """One recorded StateV1 observation, typed as the producer wrote it."""
    if not isinstance(state, dict) or state.keys() != LIFECYCLE_STATE_FIELDS.keys() or any(
            type(state[field]) is not kind for field, kind in LIFECYCLE_STATE_FIELDS.items()):
        raise ValueError(f"{name}: malformed path state {state}")
    if not 0 <= state["wire_id"] < PATH_ID_LIMIT or not 0 <= state["tuple_generation"] < 2**64:
        raise ValueError(f"{name}: path state outside the producer's uint32/uint64 range")


def lifecycle_phase_admits(phase, path_id, state, retired):
    """The sampled path's observed state is the phase; mirrors ordinaryCostPhaseAdmits."""
    if (type(path_id) is not int or not 0 <= path_id < PATH_ID_LIMIT
            or not isinstance(state, dict) or type(state.get("wire_id")) is not int or state["wire_id"] != path_id):
        raise ValueError(f"{phase}: the observation is not of the sampled path {path_id}")
    lifecycle = state.get("lifecycle")
    if phase == "negotiated-idle":
        if (path_id != 0 or lifecycle != "live" or state.get("validated") is not True
                or state.get("primary") is not True or state.get("local_use") != "active"):
            raise ValueError(f"{phase} needs live, validated, primary path zero, not {state}")
    elif phase == "validated-backup":
        if (path_id == 0 or lifecycle != "live" or state.get("validated") is not True
                or state.get("primary") is not False or state.get("local_use") != "backup"):
            raise ValueError(f"{phase} needs a live, validated backup path besides path zero, not {state}")
    elif phase == "retired":
        # A live path is not retired, even after a same-ID migration detached its old
        # transport, and a requested abandonment is not observed retirement.
        if path_id == 0 or lifecycle != retired:
            raise ValueError(f"{phase} needs the backup path {retired}, not path {path_id} {lifecycle}")
    else:
        raise ValueError(f"unknown lifecycle phase {phase}")


def check_lifecycle(record, expected_go=GO_VERSION):
    """One negotiated lifecycle-memory record from the two public-admission roles."""
    platform_profile = record.get("platform_profile")
    if platform_profile not in PROFILES:
        raise ValueError(f"unknown platform profile {platform_profile}")
    if not PROFILES[platform_profile]["negotiated_multipath"]:
        raise ValueError(f"negotiated lifecycle memory needs public multipath admission, which {platform_profile} does not have")
    if record.get("workload") != LIFECYCLE:
        raise ValueError("not a lifecycle-memory record")
    controller, retired = record.get("controller"), record.get("retired_lifecycle")
    if controller not in ("reno", "bbrv3"):
        raise ValueError(f"unknown lifecycle controller {controller}")
    if retired not in LIFECYCLE_RETIRED:
        raise ValueError(f"the qualifying retirement state is retained or closed, not {retired}")
    check_identity(record, platform_profile)
    server, client = record["server"], record["client"]
    if not same(record.get("exit"), {"server": 0, "client": 0}):
        raise ValueError(f"both roles must exit 0, not {record.get('exit')}")
    for role, result in (("server", server), ("client", client)):
        if result.get("format") != LIFECYCLE_FORMAT:
            raise ValueError(f"{role}: unsupported lifecycle record format {result.get('format')}")
        if result.get("role") != role or result.get("controller") != controller or result.get("go") != expected_go:
            raise ValueError(f"{role}: role, controller or toolchain does not match the run")
        if result.get("multipath_negotiated") is not True:
            raise ValueError(f"{role}: an unnegotiated connection is no lifecycle or backup control")
        if result.get("grant_join_source") != LIFECYCLE_BOUNDARY_SOURCES["grant_joins"]:
            raise ValueError(f"{role}: grant joins come from WaitMultipathIOStoppedV1")
    if not same(server.get("grant_joins"), {"origin": True}):
        raise ValueError("server: its grant did not join")
    if server.get("peer_closed") is not True:
        raise ValueError(f"server: the connection ended without the client's close: {server.get('close_cause')}")
    if client.get("retired_lifecycle") != retired:
        raise ValueError("client: its qualifying retirement state is not the run's")
    if not same(client.get("grant_joins"), {"origin": True, "backup": True}):
        raise ValueError("client: every grant must join, separately from detachment")
    if not same(client.get("transport_detachment"), {"transport": "backup", "detached": True,
                                                     "source": LIFECYCLE_BOUNDARY_SOURCES["transport_detachment"]}):
        raise ValueError("client: the retired path's transport did not detach")
    samples = client.get("samples")
    if not isinstance(samples, list) or tuple(sample.get("phase") for sample in samples) != LIFECYCLE_PHASES:
        raise ValueError(f"samples must be exactly {LIFECYCLE_PHASES} in order")
    for sample in samples:
        phase = sample["phase"]
        if sample.get("role") != "client":
            raise ValueError(f"{phase}: sampled by {sample.get('role')}, not the client role")
        if sample.get("multipath_negotiated") is not True:
            raise ValueError(f"{phase}: an unnegotiated connection is no lifecycle or backup control")
        expected = None if phase == "negotiated-idle" else "negotiated-idle"
        if sample.get("baseline", "missing") != expected:
            raise ValueError(f"{phase}: its matched comparison is {expected}, not {sample.get('baseline', 'missing')}")
        path_id = sample.get("path_id")
        if type(path_id) is not int or not 0 <= path_id < PATH_ID_LIMIT:
            raise ValueError(f"{phase}: no uint32 sampled path ID")
        for field in ("state_before", "state_after"):
            check_path_state(f"{phase} {field}", sample.get(field))
        if not same(sample["state_before"], sample["state_after"]):
            raise ValueError(f"{phase}: stale sample; the path left the phase during the reading")
        lifecycle_phase_admits(phase, path_id, sample.get("state_before"), retired)
        heap = check_metric(f"{phase} go_heap_live", sample.get("go_heap_live"), "bytes")
        if heap is None or sample["go_heap_live"]["source"] != LIFECYCLE_BOUNDARY_SOURCES["go_heap_live"]:
            raise ValueError(f"{phase}: no live Go-heap reading")
        check_rss(f"{phase} peak_rss", sample.get("peak_rss"), platform_profile)
    if samples[1]["path_id"] != samples[2]["path_id"]:
        raise ValueError("retirement must sample the backup's path ID")


def match_lifecycle(first, second):
    """Two valid lifecycle records that one comparison may pair: the same platform profile and
    one qualifying retirement state on both sides, with the same phase, role and path labels.
    Returns per-phase heap pairs. Which records a comparison pairs, and how it judges them, is
    Q1's protocol."""
    for record in (first, second):
        # Only a completed attempt is evidence; a failed one can still carry its payloads.
        if record.get("status") != "succeeded":
            raise ValueError(f"a comparison pairs succeeded attempts, not {record.get('status')}")
        check_lifecycle(record)
    if first["platform_profile"] != second["platform_profile"]:
        raise ValueError(f"one side is {first['platform_profile']}, the other {second['platform_profile']}; "
                         "a comparison pairs one platform profile")
    if first["retired_lifecycle"] != second["retired_lifecycle"]:
        raise ValueError(f"one side retired to {first['retired_lifecycle']}, the other to {second['retired_lifecycle']}")
    pairs = {}
    for a, b in zip(first["client"]["samples"], second["client"]["samples"]):
        if (a["phase"], a["role"], a["path_id"]) != (b["phase"], b["role"], b["path_id"]):
            raise ValueError(f"{a['phase']}: the two sides sampled different roles or paths")
        pairs[a["phase"]] = (a["go_heap_live"]["value"], b["go_heap_live"]["value"])
    return pairs


def check_accounting(records, cells=None):
    if any(record.get("mode") != "campaign" or record.get("cpu_profile", False)
           or record.get("controller", "reno") != "reno" or record.get("platform_profile") != LINUX
           for record in records):
        raise ValueError("diagnostic/smoke, profiled, BBR or native records cannot satisfy the Reno campaign inventory")
    expected = sorted(schedule(cells))
    actual = sorted((record["cell"], record["round"], record["profile"], record["seed"]) for record in records)
    if actual != expected:
        raise ValueError(f"{len(actual)} instances do not match the {len(expected)} scheduled")
    for record in records:
        check_observation(record)


def spread(values):
    return {"median": statistics.median(values), "range": [min(values), max(values)], "rounds": values}


def useful_bytes(record):
    return sum(flow["useful_bytes"] for flow in record["client"]["flows"])


def latency_margin(base, treated):
    """Microseconds above the limit: the larger of 110% of baseline or baseline plus 1 ms."""
    return treated - max(LATENCY_FACTOR * base, base + LATENCY_ALLOWANCE_US)


def workload_failures(record):
    """Execution failures of either arm, which decide an unjudged smoke. A flow that
    delivered nothing is a valid record (the Reno thresholds judge its fair progress), but
    an unjudged smoke cannot pass on it."""
    failures = []
    if record["server"]["write_errors"]:
        failures.append(f"{record['profile']}: {record['server']['write_errors']} write errors")
    # Each cell's demanded effect: every flow delivers, and offered pressure draws resets.
    for flow in record["client"]["flows"]:
        if flow["useful_bytes"] <= 0:
            failures.append(f"{record['profile']}: {flow['label']} delivered no useful bytes")
    flood = record["client"].get("flood")
    if flood and flood["sent"] and not flood["resets"]:
        failures.append(f"{record['profile']}: {flood['sent']} pressure packets drew no stateless reset")
    for item in record["client"]["flows"] + record["server"]["connections"]:
        if item["timeout_close"] or item["close_cause"]:
            failures.append(f"{record['profile']}: {item['label']} closed: {item['close_cause'] or 'timeout'}")
    return failures


def memory_readings(record, platform_profile=LINUX):
    """The server's peak RSS at the sample point and at the end, in the unit the memory rule
    compares: Linux keeps R18's VmHWM kB aliases; Darwin reads normalized bytes."""
    server = record["server"]
    if is_linux(platform_profile):
        return server["rss_kb_at_20s"], server["rss_kb_end"]
    return server["peak_rss_at_sample"]["bytes"], server["peak_rss_end"]["bytes"]


def judge_cell(cell, rounds, platform_profile=LINUX, round_numbers=None):
    """Judge one cell from its (control, opted-in) rounds, on medians of paired values.
    Failures name rounds by round_numbers when given (the protocol's N), else by index."""
    labels = list(round_numbers) if round_numbers is not None else list(range(len(rounds)))
    goodput, cpu, control_margin, send_margin = [], [], [], []
    control_p99, send_p99 = {CONTROL: [], OPTED_IN: []}, {CONTROL: [], OPTED_IN: []}
    empty = {CONTROL: [], OPTED_IN: []}
    background = {CONTROL: [], OPTED_IN: []}
    resets = {CONTROL: [], OPTED_IN: []}
    offered = {CONTROL: [], OPTED_IN: []}
    returned = {CONTROL: [], OPTED_IN: []}
    peak = {CONTROL: [], OPTED_IN: []}
    lost = {CONTROL: [], OPTED_IN: []}
    drops = {CONTROL: [], OPTED_IN: []}
    write_errors = {CONTROL: [], OPTED_IN: []}
    timeouts, failed_sends, unbounded, starved = [], [], [], []
    for round_, (base, treated) in enumerate(rounds):
        base_flow, treated_flow = flows(base, "ordinary")[0], flows(treated, "ordinary")[0]
        goodput.append(treated_flow["useful_bytes"] / base_flow["useful_bytes"])
        cpu.append((treated["server"]["window_cpu_s"] / useful_bytes(treated)) / (base["server"]["window_cpu_s"] / useful_bytes(base)))
        base_control = base_flow["control"]["p99_us"]
        treated_control = treated_flow["control"]["p99_us"]
        control_margin.append(latency_margin(base_control, treated_control))
        base_send = base["server"]["application_send_call"]["ordinary"]["p99_us"]
        treated_send = treated["server"]["application_send_call"]["ordinary"]["p99_us"]
        send_margin.append(latency_margin(base_send, treated_send))
        for name, record in ((CONTROL, base), (OPTED_IN, treated)):
            flow = flows(record, "ordinary")[0]
            control_p99[name].append(flow["control"]["p99_us"])
            send_p99[name].append(record["server"]["application_send_call"]["ordinary"]["p99_us"])
            empty[name].append(sum(1 for value in flow["series"] if value == 0))
            background[name].append(sum(f["useful_bytes"] for f in flows(record, "background")))
            peak[name].append(memory_readings(record, platform_profile)[1])
            counted = [c["packets_lost_metric"]["value"] for c in record["server"]["connections"]]
            lost[name].append(None if None in counted else sum(counted))
            drops[name].append(sum(f.get("datagram_drops", 0) for f in record["client"]["flows"]))
            write_errors[name].append(record["server"]["write_errors"])
            flood = record["client"].get("flood")
            offered[name].append(flood["sent"] if flood else 0)
            returned[name].append(flood["resets"] if flood else 0)
            if flood and flood["sent"]:
                resets[name].append(flood["resets"] / flood["sent"])
        closes = treated["client"]["flows"] + treated["server"]["connections"]
        if any(item["timeout_close"] for item in closes):
            timeouts.append(labels[round_])
        if treated["server"]["write_errors"] or any(item["close_cause"] and not item["timeout_close"] for item in closes):
            failed_sends.append(labels[round_])
        at_sample, end = memory_readings(treated, platform_profile)
        if end > MEMORY_GROWTH_CEILING * at_sample:
            unbounded.append(labels[round_])
        if any(value == 0 for flow in treated["client"]["flows"] for value in flow["series"]):
            starved.append(labels[round_])
    failures = []
    if statistics.median(goodput) < GOODPUT_FLOOR:
        failures.append(f"goodput ratio {statistics.median(goodput):.3f} below {GOODPUT_FLOOR}")
    if statistics.median(cpu) > CPU_CEILING:
        failures.append(f"CPU per useful byte ratio {statistics.median(cpu):.3f} above {CPU_CEILING}")
    if statistics.median(control_margin) > 0:
        failures.append(f"control p99 {statistics.median(control_margin):.0f} us over its limit")
    if statistics.median(send_margin) > 0:
        failures.append(f"application send-call p99 {statistics.median(send_margin):.0f} us over its limit")
    if timeouts:
        failures.append(f"timeout-only close in rounds {timeouts}")
    if failed_sends:
        failures.append(f"write error or non-timeout close in rounds {failed_sends}")
    if unbounded:
        failures.append(f"memory kept growing in rounds {unbounded}")
    if starved:
        failures.append(f"fair progress: an empty second in rounds {starved}")
    return {
        "cell": cell,
        "passed": not failures,
        "failures": failures,
        "goodput_ratio": spread(goodput),
        "cpu_per_useful_byte_ratio": spread(cpu),
        "control_p99_margin_us": spread(control_margin),
        "application_send_call_p99_margin_us": spread(send_margin),
        "control_p99_us": control_p99,
        "application_send_call_p99_us": send_p99,
        "empty_seconds": empty,
        "background_bytes": background,
        "stateless_reset_share": resets,
        "stateless_offered_packets": offered,
        "stateless_resets_received": returned,
        ("peak_rss_kb" if is_linux(platform_profile) else "peak_rss_bytes"): peak,
        "packets_lost": lost,
        "datagram_drops": drops,
        "write_errors": write_errors,
    }


def summarize(records, cells=None):
    check_accounting(records, cells)
    keyed = {(record["cell"], record["round"], record["profile"]): record for record in records}
    verdicts = {}
    for cell in schedule_cells(cells):
        rounds = [(keyed[(cell, round_, CONTROL)], keyed[(cell, round_, OPTED_IN)]) for round_ in range(ROUNDS)]
        verdicts[cell] = judge_cell(cell, rounds)
    failed = [cell for cell, verdict in verdicts.items() if not verdict["passed"]]
    contaminated = sum(1 for record in records if record["contaminated"])
    return {
        "passed": not failed and not contaminated,
        "failed_cells": failed,
        "cells": verdicts,
        "contaminated_observations": contaminated,
    }


def foreign_limit_s(duration_s):
    return FOREIGN_SHARE_LIMIT * duration_s


def rerun_due(pair, attempt, reruns_used):
    """One recorded rerun of a contaminated pair. The rule never sees a result."""
    return attempt == 0 and reruns_used < MAX_RERUN_PAIRS and any(record["contaminated"] for record in pair)


MAX_CPU_ID = 8191


def parse_cpu_list(spec, *, max_cpu=MAX_CPU_ID, available=None):
    """Parse a standard Linux CPU list (e.g. '0-3', '0,2,4-5') into sorted unique CPU IDs.

    When available is supplied, ranges are checked against available's bounds and size
    before integer-range expansion; otherwise max_cpu bounds standalone parsing."""
    if not isinstance(spec, str) or not spec.strip():
        raise ValueError(f"empty or non-string CPU list {spec!r}")
    available_set = None
    min_avail = max_avail = None
    if available is not None:
        available_set = set(available)
        if not available_set:
            raise ValueError("no available CPUs supplied for CPU list validation")
        min_avail, max_avail = min(available_set), max(available_set)
    cpus = []
    seen = set()
    for token in spec.split(","):
        part = token.strip()
        if not part:
            raise ValueError(f"malformed CPU list {spec!r}")
        if "-" in part:
            pieces = part.split("-")
            if (len(pieces) != 2
                    or not (pieces[0].isascii() and pieces[0].isdigit())
                    or not (pieces[1].isascii() and pieces[1].isdigit())):
                raise ValueError(f"malformed CPU range {part!r} in {spec!r}")
            start, end = int(pieces[0]), int(pieces[1])
            if start > end:
                raise ValueError(f"reversed CPU range {part!r} in {spec!r}")
            if available_set is not None:
                if start < min_avail or end > max_avail or (end - start + 1) > len(available_set):
                    raise ValueError(
                        f"CPU range {part!r} in {_summarize_cpu_spec(spec)} is outside available CPUs "
                        f"{_summarize_cpu_set(available_set)}"
                    )
            elif max_cpu is not None and end > max_cpu:
                raise ValueError(
                    f"CPU range {part!r} in {_summarize_cpu_spec(spec)} exceeds maximum supported CPU ID {max_cpu}"
                )
            ids = range(start, end + 1)
        else:
            if not (part.isascii() and part.isdigit()):
                raise ValueError(f"malformed CPU ID {part!r} in {_summarize_cpu_spec(spec)}")
            cpu_id = int(part)
            if available_set is None and max_cpu is not None and cpu_id > max_cpu:
                raise ValueError(
                    f"CPU ID {cpu_id} in {_summarize_cpu_spec(spec)} exceeds maximum supported CPU ID {max_cpu}"
                )
            ids = (cpu_id,)
        for cpu in ids:
            if cpu in seen:
                raise ValueError(f"duplicate CPU ID {cpu} in {spec!r}")
            seen.add(cpu)
            cpus.append(cpu)
    return tuple(sorted(cpus))


def format_cpu_list(cpus):
    """Format sorted unique CPU IDs into a compact Linux taskset -c CPU list."""
    ordered = sorted(set(cpus))
    if not ordered:
        raise ValueError("cannot format empty CPU set")
    ranges = []
    start = prev = ordered[0]
    for cpu in ordered[1:]:
        if cpu == prev + 1:
            prev = cpu
        else:
            ranges.append(f"{start}-{prev}" if start != prev else str(start))
            start = prev = cpu
    ranges.append(f"{start}-{prev}" if start != prev else str(start))
    return ",".join(ranges)


def _summarize_cpu_set(cpus, *, max_chars=80):
    """Format a CPU set concisely for diagnostics while preserving exact small sets."""
    ordered = sorted(set(cpus))
    formatted = format_cpu_list(ordered)
    if len(formatted) <= max_chars:
        return formatted
    return f"{len(ordered)} CPUs ({ordered[0]}..{ordered[-1]})"


def _summarize_cpu_spec(spec, *, max_chars=80):
    if len(spec) <= max_chars:
        return repr(spec)
    return repr(spec[:max_chars - 3] + "...")


def available_linux_cpus():
    """Observe the invoking session's eligible online Linux CPU IDs."""
    if not hasattr(os, "sched_getaffinity"):
        raise RuntimeError("cannot observe Linux CPU affinity on this host")
    affinity = set(os.sched_getaffinity(0))
    online_path = Path("/sys/devices/system/cpu/online")
    if online_path.exists():
        online = set(parse_cpu_list(online_path.read_text().strip()))
        affinity &= online
    if not affinity:
        raise RuntimeError("no online eligible Linux CPUs observed")
    return tuple(sorted(affinity))


def validate_linux_placement(server_cpus, client_cpus, counter_cpus, available, relay_cpus=None):
    """Validate disjoint role CPU sets and covering scheduler-counter CPUs against observed available CPUs."""
    available_set = set(available)
    if not available_set:
        raise ValueError("no available CPUs supplied for placement validation")
    roles = [
        ("server", parse_cpu_list(server_cpus, available=available_set)),
        ("client", parse_cpu_list(client_cpus, available=available_set)),
    ]
    if relay_cpus is not None:
        roles.append(("relay", parse_cpu_list(relay_cpus, available=available_set)))
    role_union = set()
    for name, ids in roles:
        id_set = set(ids)
        overlap = sorted(role_union & id_set)
        if overlap:
            raise ValueError(f"{name} CPUs overlap another role on CPU(s) {overlap}")
        role_union |= id_set
    if counter_cpus is None:
        counter_ids = tuple(sorted(role_union))
    elif isinstance(counter_cpus, str):
        counter_ids = parse_cpu_list(counter_cpus, available=available_set)
    elif isinstance(counter_cpus, range):
        if not counter_cpus:
            raise ValueError("empty counter CPU set")
        lo, hi = min(counter_cpus[0], counter_cpus[-1]), max(counter_cpus[0], counter_cpus[-1])
        if lo < min(available_set) or hi > max(available_set) or len(counter_cpus) > len(available_set):
            raise ValueError(
                f"counter CPU range {lo}-{hi} is outside available CPUs {_summarize_cpu_set(available_set)}"
            )
        counter_ids = tuple(sorted(set(counter_cpus)))
    else:
        counter_ids = tuple(sorted(set(int(c) for c in counter_cpus)))
        if not counter_ids:
            raise ValueError("empty counter CPU set")
    counter_set = set(counter_ids)
    unavailable = sorted((role_union | counter_set) - available_set)
    if unavailable:
        raise ValueError(
            f"CPU(s) {_summarize_cpu_set(unavailable)} are not in available CPUs {_summarize_cpu_set(available_set)}"
        )
    uncovered = sorted(role_union - counter_set)
    if uncovered:
        raise ValueError(f"scheduler counter CPUs {list(counter_ids)} must cover all role CPUs; missing {uncovered}")
    placement = {
        "server_cpus": format_cpu_list(roles[0][1]),
        "client_cpus": format_cpu_list(roles[1][1]),
        "server_cpu_ids": list(roles[0][1]),
        "client_cpu_ids": list(roles[1][1]),
        "counter_cpus": list(counter_ids),
        "available_cpus": sorted(available_set),
        "host_core_attribution": HOST_CORE_ATTRIBUTION_UNTRACED,
    }
    if relay_cpus is not None:
        placement["relay_cpus"] = format_cpu_list(roles[2][1])
        placement["relay_cpu_ids"] = list(roles[2][1])
    return placement


def resolve_linux_placement(platform_profile, server_cpus=None, client_cpus=None, counter_cpus=None, relay_cpus=None):
    """Resolve Linux role and counter CPU sets. linux-arm64 and explicit overrides always validate
    against observed available CPUs; default linux-amd64 preserves R18's historical masks."""
    if not is_linux(platform_profile):
        return None
    if platform_profile == LINUX and server_cpus is None and client_cpus is None and counter_cpus is None and relay_cpus is None:
        return {
            "server_cpus": SERVER_CPUS,
            "client_cpus": CLIENT_CPUS,
            "server_cpu_ids": list(parse_cpu_list(SERVER_CPUS)),
            "client_cpu_ids": list(parse_cpu_list(CLIENT_CPUS)),
            "counter_cpus": list(FIXTURE_CPUS),
        }
    default_server = ARM64_SERVER_CPUS if platform_profile == LINUX_ARM64 else SERVER_CPUS
    default_client = ARM64_CLIENT_CPUS if platform_profile == LINUX_ARM64 else CLIENT_CPUS
    default_counters = None if platform_profile == LINUX_ARM64 else (None if (server_cpus or client_cpus) else FIXTURE_CPUS)
    return validate_linux_placement(
        server_cpus if server_cpus is not None else default_server,
        client_cpus if client_cpus is not None else default_client,
        counter_cpus if counter_cpus is not None else default_counters,
        available_linux_cpus(),
        relay_cpus=relay_cpus,
    )


def schedstat_running_ns():
    running = {}
    for line in (PROC_ROOT / "schedstat").read_text().splitlines():
        if line.startswith("cpu"):
            parts = line.split()
            running[int(parts[0][3:])] = int(parts[7])
    return running


def schedstat_sum_ns(running, counter_cpus):
    missing = [cpu for cpu in counter_cpus if cpu not in running]
    if missing:
        raise ValueError(f"CPU(s) {missing} missing from /proc/schedstat")
    return sum(running[cpu] for cpu in counter_cpus)


def softirqd_ns(counter_cpus=FIXTURE_CPUS, require_all=False):
    counter_set = set(counter_cpus)
    seen = set()
    ticks = 0
    for entry in PROC_ROOT.iterdir():
        if not (entry.name.isascii() and entry.name.isdigit()):
            continue
        try:
            stat = (entry / "stat").read_bytes()
        except OSError:
            continue
        open_paren = stat.find(b"(")
        close_paren = stat.rfind(b")")
        if open_paren == -1 or close_paren <= open_paren:
            continue
        name = stat[open_paren + 1:close_paren]
        if name.startswith(b"ksoftirqd/"):
            suffix = name[len(b"ksoftirqd/"):]
            if not suffix or not suffix.isdigit():
                continue
            cpu = int(suffix)
            if cpu in counter_set:
                fields = stat[close_paren + 1:].split()
                if len(fields) < 13 or not fields[11].isdigit() or not fields[12].isdigit():
                    continue
                ticks += int(fields[11]) + int(fields[12])
                seen.add(cpu)
    if require_all:
        missing = sorted(counter_set - seen)
        if missing:
            raise ValueError(f"ksoftirqd counter(s) missing or unreadable for CPU(s) {missing}")
    return ticks * 1e9 / os.sysconf("SC_CLK_TCK")


def fixture_busy_share(sample_s=2.0, counter_cpus=FIXTURE_CPUS):
    before = schedstat_running_ns()
    time.sleep(sample_s)
    after = schedstat_running_ns()
    schedstat_sum_ns(before, counter_cpus)
    schedstat_sum_ns(after, counter_cpus)
    return max((after[cpu] - before[cpu]) / (sample_s * 1e9) for cpu in counter_cpus)


def wait_quiet(log, counter_cpus=FIXTURE_CPUS):
    waited = 0.0
    while True:
        busy = subprocess.run(["pgrep", "-f", HOST_BUSY_PATTERN], capture_output=True, check=False).returncode == 0
        share = fixture_busy_share(counter_cpus=counter_cpus)
        # Background processes on other cores do not contaminate the fixture.
        if share < QUIET_BUSY_SHARE:
            return {"waited_s": waited, "fixture_busy_share": share, "named_process_present": busy}
        log(f"host busy: named process {busy}, fixture share {share:.3f}")
        time.sleep(13)
        waited += 15
        if waited > QUIET_WAIT_LIMIT_S:
            raise RuntimeError(f"host stayed busy for {waited:.0f} s")


class HostObservationError(ValueError):
    """A host observation that cannot attribute activity: unavailable or inconclusive."""

    def __init__(self, status, reason):
        super().__init__(reason)
        self.status = status


CLUSTER_NAME = re.compile(r"^(?P<kind>[EP])\d*-Cluster$")
CLUSTER_CLASS = {"E": "efficiency", "P": "performance"}


def parse_powermetrics(raw):
    """powermetrics --format plist writes NUL-separated plist records; plistlib owns their
    syntax. A malformed record fails. Only a final record cut off by stopping the sampler
    is set aside, as tail bytes that are not evidence. Returns (records, tail bytes)."""
    chunks = raw.split(b"\0")
    records, tail = [], 0
    for index, chunk in enumerate(chunks):
        if not chunk.strip():
            continue
        try:
            record = plistlib.loads(chunk.strip(), fmt=plistlib.FMT_XML)
        except Exception as error:
            if index == len(chunks) - 1:
                tail = len(chunk)
                continue
            raise ValueError(f"malformed powermetrics plist record {index}: {error}") from error
        if not isinstance(record, dict):
            raise ValueError(f"powermetrics plist record {index} is not a dictionary")
        records.append(record)
    return records, tail


def delta_records(records):
    """The adapter's per-record rules, shared with the X3 capture reader: every record is a
    positive delta sample (is_delta true, a positive integer elapsed_ns) whose processor
    clusters carry E/P names, supported idle and down residency and no repeated name, and
    every record has the same cluster set. Returns the cluster names, each record's
    elapsed_ns and each cluster's elapsed-weighted active time; anything else is
    inconclusive."""
    names, active, elapsed_ns = None, {}, []
    for index, record in enumerate(records):
        elapsed = record.get("elapsed_ns")
        if record.get("is_delta") is not True or type(elapsed) is not int or elapsed <= 0:
            raise HostObservationError("inconclusive", f"record {index} is not a positive delta sample")
        clusters = record.get("processor", {}).get("clusters") if isinstance(record.get("processor"), dict) else None
        if not isinstance(clusters, list) or not clusters:
            raise HostObservationError("inconclusive", f"record {index} has no processor clusters")
        seen = []
        for cluster in clusters:
            name = cluster.get("name") if isinstance(cluster, dict) else None
            if not isinstance(name, str) or not CLUSTER_NAME.match(name):
                raise HostObservationError("inconclusive", f"unsupported cluster name {name!r}")
            if name in seen:
                raise HostObservationError("inconclusive", f"record {index} repeated cluster {name}")
            shares = [cluster.get(field) for field in ("idle_ratio", "down_ratio")]
            if any(type(share) not in (int, float) or not math.isfinite(share) or not 0 <= share <= 1
                   for share in shares) or sum(shares) > 1 + 1e-9:
                raise HostObservationError("inconclusive", f"{name}: unsupported idle/down residency {shares!r}")
            seen.append(name)
            active[name] = active.get(name, 0.0) + elapsed * max(0.0, 1 - sum(shares))
        if names is not None and seen != names:
            raise HostObservationError("inconclusive", f"record {index} changed the cluster set")
        names = seen
        elapsed_ns.append(elapsed)
    return names or [], elapsed_ns, active


def cluster_activity(records, coverage):
    """Elapsed-weighted active residency (1 - idle_ratio - down_ratio) of each CPU cluster,
    labeled by the producer's E/P cluster name, averaged over the sampler's lifetime.

    coverage holds the driver's monotonic times: the window, a launch read before the
    sampler could exist, and a stop read after it was reaped. Delta samples are contiguous
    (each covers the time since the previous one) from some unknown start delay after
    launch, and they finish before the stop, so they certainly cover the window only when
    their total elapsed time reaches the window's end from launch and reaches back to its
    start from the stop. Second-resolution timestamps are not used. Unsupported fields or
    uncertain coverage are inconclusive."""
    if not records:
        raise HostObservationError("inconclusive", "no complete powermetrics record")
    names, elapsed_ns, active = delta_records(records)
    elapsed_total = sum(elapsed_ns)
    total_s = elapsed_total / 1e9
    lifetime_s = coverage["stopped"] - coverage["launched"]
    if total_s > lifetime_s + SAMPLER_SLACK_S:
        raise HostObservationError("inconclusive", f"records claim {total_s:.3f} s of a {lifetime_s:.3f} s sampler lifetime")
    if coverage["launched"] + total_s < coverage["window_end"] or coverage["stopped"] - total_s > coverage["window_start"]:
        raise HostObservationError("inconclusive",
                                   f"{total_s:.3f} s of samples cannot be placed over the whole window")
    return {
        "status": "observed",
        "scope": "sampler lifetime, which brackets the window",
        "records": len(records),
        "elapsed_ns": elapsed_total,
        "clusters": [{"name": name, "class": CLUSTER_CLASS[CLUSTER_NAME.match(name)["kind"]],
                      "active_ratio": active[name] / elapsed_total} for name in names],
    }


def powermetrics_command(mode="driver-stopped"):
    """The sampler route D6 A authorizes: the owner-installed wrapper, which runs exactly one
    of the protocol's two powermetrics argument lists (powermetrics_wrapper.py). sudo -n
    never prompts, so a missing grant fails at once and is recorded unavailable. The
    driver-stopped mode stops when its standard input closes; bounded is X3's capture."""
    return [SUDO, "-n", SAMPLER_WRAPPER, mode]


def launch_sampler(command, stdout, stderr):
    """Launch the sampler with a pipe as its standard input. The pipe's write end is the
    driver's only handle on it: Popen makes that end non-inheritable, so roles launched
    later never hold it, and the driver's exit, even by SIGKILL, closes it and stops the
    sampler. Its own session has no controlling terminal, so sudo cannot place a terminal
    between the pipe and the wrapper, and terminal interrupts reach only the driver."""
    return subprocess.Popen(command, stdin=subprocess.PIPE, stdout=stdout, stderr=stderr, start_new_session=True)


def stop_sampler(process, timeout):
    """Close the sampler's standard input, then wait up to timeout for it to exit. Never
    signals it: under sudo it runs as root. Returns whether it was reaped."""
    process.stdin.close()
    try:
        process.wait(timeout=timeout)
    except subprocess.TimeoutExpired:
        return False
    return True


class DeferredInterrupts:
    """SIGINT and SIGTERM during one observation. They raise only inside an interruptible
    wait; anywhere else (child launch and registration, teardown, sampler stop and
    attribution) they are recorded and honored once teardown ends: every role reaped and
    the sampler reaped or left unconfirmed after its bounded stop. The handler disarms
    before raising, so a second signal cannot interrupt the cleanup the first began.
    Children keep the caller's delivery: nothing is masked, exec resets the handler to the
    default, and an inherited ignore stays installed, so children inherit it too."""

    SIGNALS = (signal.SIGINT, signal.SIGTERM)

    def __enter__(self):
        # All state exists before the first handler can run.
        self.pending, self.armed, self.installed = [], False, []
        self.previous = {number: signal.getsignal(number) for number in self.SIGNALS}
        try:
            for number in self.SIGNALS:
                if self.previous[number] is not signal.SIG_IGN:
                    signal.signal(number, self.handle)
                    self.installed.append(number)
        except BaseException:
            self.restore()
            raise
        return self

    def restore(self):
        for number in self.installed:
            previous = self.previous[number]
            signal.signal(number, signal.SIG_DFL if previous is None else previous)
        self.installed = []

    def handle(self, number, frame):
        self.pending.append(number)
        if self.armed:
            self.armed = False
            raise KeyboardInterrupt(signal.Signals(number).name)

    @contextlib.contextmanager
    def interruptible(self):
        self.armed = True  # armed first: a signal after this raises; one before is pending
        try:
            if self.pending:
                self.armed = False
                raise KeyboardInterrupt(signal.Signals(self.pending[0]).name)
            yield
        finally:
            self.armed = False

    def __exit__(self, kind, error, traceback):
        self.restore()
        if error is None and self.pending:
            number = self.pending[0]
            handler = self.previous[number]
            if callable(handler):
                handler(number, None)  # the caller's handler, such as main's SIGTERM conversion
            raise KeyboardInterrupt(signal.Signals(number).name)
        return False


def window_bounds(start_at_unix_ns, warmup_s, window_s, monotonic=time.monotonic, wall_ns=time.time_ns):
    """The roles' wall-clock window on this process's monotonic clock. The wall-clock read
    is bracketed by monotonic reads, so the window starts no earlier than the first bound
    and ends no later than the second, whatever preemption separated the reads."""
    before = monotonic()
    wall = wall_ns()
    after = monotonic()
    offset = (start_at_unix_ns - wall) / 1e9 + warmup_s
    return before + offset, after + offset + window_s


class HostSampler:
    """One optional host sampler bracketing an observation. It is stopped by closing its
    standard input and joined within a bound, and its raw output is kept as host.plist. A
    sampler not joined within the bound may still be writing host.plist, so its record
    describes a snapshot of the bytes read, kept beside the live file."""

    def __init__(self, command, directory):
        self.command, self.directory = command, directory
        self.raw_path, self.log_path = directory / "host.plist", directory / "host.log"
        self.snapshot_path = directory / "host.snapshot.plist"
        self.process, self.started, self.launch_error = None, None, None
        self.halted, self.reaped = None, None

    def start(self):
        """A sampler that cannot launch leaves the observation running, unattributed. The
        launch is read first, so no sample can predate it."""
        self.started = time.monotonic()
        try:
            with self.raw_path.open("wb") as raw, self.log_path.open("wb") as log:
                self.process = launch_sampler(self.command, stdout=raw, stderr=log)
        except OSError as error:
            self.launch_error = f"{type(error).__name__}: {error}"

    def stop(self):
        """Close standard input and wait for the sampler, bounded by SAMPLER_STOP_S; returns
        whether it exited before being stopped. SIGINT and SIGTERM stay blocked for this
        bounded section, so an operator interrupt is delivered after the bounded wait ends,
        whether or not it reaped the sampler, rather than between its steps. Standard input
        closes first, so even a failed wait leaves the sampler stopping on its own."""
        if self.process is None:
            return False
        interrupts = {signal.SIGINT, signal.SIGTERM}
        blocked = signal.pthread_sigmask(signal.SIG_BLOCK, interrupts)
        try:
            early = self.process.poll() is not None  # poll reaps an exited sampler
            self.reaped = stop_sampler(self.process, SAMPLER_STOP_S)
        finally:
            signal.pthread_sigmask(signal.SIG_SETMASK, blocked)
        return early

    def halt(self):
        """Stop the sampler once, within the bound, recording the stop request time and the
        time the wait ended."""
        if self.halted is None:
            requested = time.monotonic()
            early = self.stop()
            # Read after the wait: only when it reaped the sampler does no sample postdate it.
            self.halted = (requested, early, time.monotonic())
        return self.halted

    def finish(self, window_start, window_end):
        """Stop the sampler if it is still running and attribute what it recorded, for
        conservative monotonic window bounds (the earliest start and the latest end)."""
        requested, early, stopped_at = self.halt()
        raw = self.raw_path.read_bytes() if self.raw_path.exists() else b""
        unconfirmed = self.process is not None and not self.reaped
        retained = self.raw_path
        if unconfirmed:
            # The sampler may still hold host.plist as its stdout, so the digest describes a
            # snapshot of exactly these bytes. The live file is never replaced or renamed.
            retained = self.snapshot_path
            with retained.open("xb") as snapshot:
                snapshot.write(raw)
        result = {"command": self.command, "exit": self.process.returncode if self.process else None,
                  "joined": self.process is not None and self.process.returncode is not None,
                  "raw_path": str(retained), "raw_bytes": len(raw),
                  "raw_sha256": hashlib.sha256(raw).hexdigest()}
        if unconfirmed:
            result.update(live_raw_path=str(self.raw_path),
                          live_raw_note="the unconfirmed sampler may still hold this file as its stdout "
                                        "and append to it, so it may still grow past the snapshot")
        try:
            if self.process is None:
                raise HostObservationError("unavailable", f"sampler never launched: {self.launch_error}")
            if not self.reaped:
                raise HostObservationError("unavailable", f"sampler not confirmed stopped within {SAMPLER_STOP_S} s "
                                                          "after its stdin closed; it was not signaled")
            log = self.log_path.read_text(errors="replace").strip()[-500:]
            if early and self.process.returncode != 0:
                raise HostObservationError("unavailable", f"sampler exited {self.process.returncode}: {log}")
            if self.started > window_start:
                raise HostObservationError("inconclusive", "sampler started after the window began")
            if early or requested < window_end:
                raise HostObservationError("inconclusive", "sampler ended before the window ended")
            records, tail = parse_powermetrics(raw)
            coverage = {"launched": self.started, "stopped": stopped_at,
                        "window_start": window_start, "window_end": window_end}
            result.update(cluster_activity(records, coverage), tail_bytes=tail)
        except HostObservationError as error:
            result.update(status=error.status, reason=str(error))
        except ValueError as error:
            result.update(status="inconclusive", reason=str(error))
        return result


def role_command(binary, cpu_profile=None, test="TestOrdinaryCostRole", timeout_s=SETUP_S + WARMUP_S + WINDOW_S + 60):
    command = [binary, f"-test.run=^{test}$", "-test.count=1", "-test.v", f"-test.timeout={timeout_s}s"]
    if cpu_profile is not None:
        command.append(f"-test.cpuprofile={cpu_profile}")
    return command


def check_role_log(role, output, test="TestOrdinaryCostRole"):
    if output.count(f"--- PASS: {test} ") != 1:
        raise ValueError(f"{role} must pass exactly once:\n{output[-2000:]}")


def run_observation(binary, directory, cell, round_, profile, seed, warmup_s=WARMUP_S,
                    window_s=WINDOW_S, timeout_s=135, record=None, controller="reno", cpu_profile=False,
                    platform_profile=LINUX, host_sampler=False, placement=None, expected_go=GO_VERSION):
    """One instance; every launched role is reaped, even after a partial launch, and a host
    sampler is reaped or, if its bounded stop is not confirmed, left running unsignaled and
    recorded unavailable. Linux pins the roles and attributes foreign CPU over validated
    scheduler counters; Darwin reports optional host activity instead."""
    record = record if record is not None else {}
    linux = is_linux(platform_profile)
    if linux:
        if placement is None:
            placement = resolve_linux_placement(platform_profile)
        counter_cpus = placement["counter_cpus"]
        server_cpus, client_cpus = placement["server_cpus"], placement["client_cpus"]
        server_procs = str(len(placement["server_cpu_ids"])) if "server_cpu_ids" in placement else "4"
        client_procs = str(len(placement["client_cpu_ids"])) if "client_cpu_ids" in placement else "4"
    else:
        counter_cpus = None
        server_cpus = client_cpus = None
        server_procs = client_procs = "4"
    directory.mkdir(parents=True, exist_ok=False)
    spec = {
        "cell": cell, "profile": profile, "seed": seed, "address": SERVER_ADDRESS, "controller": controller,
        "start_at_unix_ns": time.time_ns() + SETUP_S * 10**9,
        "warmup_ns": warmup_s * 10**9, "window_ns": window_s * 10**9,
    }
    env = {key: value for key, value in os.environ.items() if not key.startswith("QUIC_GO_")}
    processes, usage = {}, {}
    before = schedstat_running_ns() if linux else None
    if linux:
        schedstat_sum_ns(before, counter_cpus)
    require_softirq = platform_profile == LINUX_ARM64
    if linux:
        if require_softirq:
            softirq_before = softirqd_ns(counter_cpus, require_all=True)
        else:
            softirq_before = softirqd_ns() if counter_cpus == FIXTURE_CPUS else softirqd_ns(counter_cpus)
    else:
        softirq_before = None
    begun = time.monotonic()
    deadline = begun + timeout_s
    # The window in this process's monotonic clock, for the sampler's coverage.
    window = window_bounds(spec["start_at_unix_ns"], warmup_s, window_s)
    sampler = HostSampler(powermetrics_command(), directory) if host_sampler else None
    host = {"status": "unavailable", "reason": "no host sampler selected; Q1 selects and authorizes one"}

    def reap(role, process, timeout=None):
        # Only this script reaps children: the RUSAGE_CHILDREN delta belongs to this role.
        previous = resource.getrusage(resource.RUSAGE_CHILDREN)
        try:
            process.wait(timeout=timeout)
        finally:
            current = resource.getrusage(resource.RUSAGE_CHILDREN)
            usage[role] = usage.get(role, 0) + (current.ru_utime + current.ru_stime
                                               - previous.ru_utime - previous.ru_stime)

    with DeferredInterrupts() as interrupts:
        try:
            if sampler:
                sampler.start()
            for role, cpus, procs, process_env in (
                ("server", server_cpus, server_procs, dict(env, **PROFILES[platform_profile]["cells"][cell]["env"])),
                ("client", client_cpus, client_procs, env),
            ):
                role_spec = dict(spec, role=role, output=str(directory / f"{role}.json"))
                command = role_command(binary, directory / f"{role}.cpu.pprof" if cpu_profile else None)
                with (directory / f"{role}.log").open("w") as log:
                    processes[role] = subprocess.Popen(
                        ["taskset", "-c", cpus, *command] if linux else command,
                        env=dict(process_env, GOMAXPROCS=procs, ORDINARY_COST_SPEC=json.dumps(role_spec)),
                        stdout=log, stderr=subprocess.STDOUT,
                    )
            for role, process in processes.items():
                with interrupts.interruptible():  # the only point an operator interrupt raises
                    reap(role, process, timeout=max(0, deadline - time.monotonic()))
                if process.returncode != 0:
                    raise ValueError(f"{cell}/{profile} {role} exit {process.returncode}")
        finally:
            # Not interruptible: terminate both roles before waiting on either, keep their
            # facts, then stop the sampler. No failed launch or interrupt leaves a role alive;
            # only a sampler not confirmed stopped is left running, unsignaled.
            try:
                for process in processes.values():
                    if process.returncode is None:
                        process.kill()
                for role, process in processes.items():
                    if process.returncode is None:
                        reap(role, process)
            finally:
                record.update(cell=cell, round=round_, profile=profile, seed=seed, controller=controller,
                              platform_profile=platform_profile, cpu_profile=cpu_profile,
                              timing_eligible=not cpu_profile, process_cpu_s=usage,
                              exit={role: process.returncode for role, process in processes.items()})
                if platform_profile == LINUX_ARM64:
                    record["cpu_placement"] = placement
                try:
                    if sampler:
                        sampler.halt()
                finally:
                    occupied = time.monotonic() - begun
                    record["occupied_s"] = occupied
    # Every role is reaped and the sampler is reaped or recorded unconfirmed: parsing the
    # capture is ordinary, cancellable work.
    if sampler:
        host = sampler.finish(*window)
    if linux:
        running = schedstat_running_ns()
        running_delta = schedstat_sum_ns(running, counter_cpus) - schedstat_sum_ns(before, counter_cpus)
        if require_softirq:
            softirq_after = softirqd_ns(counter_cpus, require_all=True)
        else:
            softirq_after = softirqd_ns() if counter_cpus == FIXTURE_CPUS else softirqd_ns(counter_cpus)
        foreign = (running_delta - (softirq_after - softirq_before)) / 1e9 - sum(usage.values())
        if platform_profile == LINUX:
            record.update(foreign_cpu_s=foreign, contaminated=foreign > foreign_limit_s(occupied))
        else:
            # Keep measured guest CPU estimate without applying amd64's historical 5% threshold.
            record["foreign_cpu_s"] = foreign
    else:
        record["host_activity"] = host
    for role in processes:
        check_role_log(role, (directory / f"{role}.log").read_text())
        def reject_nonfinite(value):
            raise ValueError(f"{role}: nonfinite JSON number {value}")
        record[role] = json.loads((directory / f"{role}.json").read_text(), parse_constant=reject_nonfinite)
    check_observation(record, expected_go=expected_go)
    if cpu_profile:
        paths = {role: directory / f"{role}.cpu.pprof" for role in processes}
        if any(not path.is_file() or path.stat().st_size == 0 for path in paths.values()):
            raise ValueError("missing CPU profile")
        record["cpu_profiles"] = {role: str(path) for role, path in paths.items()}
    return record


def run_lifecycle(binary, directory, controller, retired, timeout_s, record, platform_profile=LINUX,
                  placement=None, expected_go=GO_VERSION):
    """One negotiated lifecycle-memory observation: an unsampled server role and the
    sampled client role, each its own process. Every launched role is reaped, even after a
    partial launch, before either record is read."""
    if platform_profile not in PROFILES:
        raise ValueError(f"unknown platform profile {platform_profile}")
    if not PROFILES[platform_profile]["negotiated_multipath"]:
        raise ValueError(f"negotiated lifecycle memory needs public multipath admission, which {platform_profile} does not have")
    linux = is_linux(platform_profile)
    if linux:
        if placement is None:
            placement = resolve_linux_placement(platform_profile)
        server_cpus, client_cpus = placement["server_cpus"], placement["client_cpus"]
        server_procs = str(len(placement["server_cpu_ids"])) if "server_cpu_ids" in placement else "4"
        client_procs = str(len(placement["client_cpu_ids"])) if "client_cpu_ids" in placement else "4"
    else:
        server_cpus = client_cpus = None
        server_procs = client_procs = "4"
    directory.mkdir(parents=True, exist_ok=False)
    test = "TestOrdinaryCostLifecycleRole"
    # The roles stop on their own before the driver's deadline would kill them.
    spec = {"controller": controller, "address": SERVER_ADDRESS, "retired_lifecycle": retired,
            "timeout_ns": int(max(1, timeout_s - 10) * 10**9)}
    env = {key: value for key, value in os.environ.items() if not key.startswith("QUIC_GO_")}
    processes = {}
    begun = time.monotonic()
    deadline = begun + timeout_s
    with DeferredInterrupts() as interrupts:
        try:
            # The client's handshake retransmits until the server listens, so no readiness
            # message is needed; the server goes first all the same.
            for role, cpus, procs in (("server", server_cpus, server_procs), ("client", client_cpus, client_procs)):
                role_spec = dict(spec, role=role, output=str(directory / f"{role}.json"))
                command = role_command(binary, test=test, timeout_s=int(timeout_s))
                with (directory / f"{role}.log").open("w") as log:
                    processes[role] = subprocess.Popen(
                        ["taskset", "-c", cpus, *command] if linux else command,
                        env=dict(env, GOMAXPROCS=procs, ORDINARY_COST_LIFECYCLE_SPEC=json.dumps(role_spec)),
                        stdout=log, stderr=subprocess.STDOUT,
                    )
            for role in ("client", "server"):
                with interrupts.interruptible():
                    processes[role].wait(timeout=max(0, deadline - time.monotonic()))
                if processes[role].returncode != 0:
                    raise ValueError(f"lifecycle {role} exit {processes[role].returncode}")
        finally:
            for process in processes.values():
                if process.returncode is None:
                    process.kill()
            for process in processes.values():
                if process.returncode is None:
                    process.wait()
            record.update(workload=LIFECYCLE, controller=controller, platform_profile=platform_profile,
                          retired_lifecycle=retired, occupied_s=time.monotonic() - begun,
                          exit={role: process.returncode for role, process in processes.items()})
    for role in processes:
        check_role_log(role, (directory / f"{role}.log").read_text(), test)
        def reject_nonfinite(value):
            raise ValueError(f"{role}: nonfinite JSON number {value}")
        record[role] = json.loads((directory / f"{role}.json").read_text(), parse_constant=reject_nonfinite)
    check_lifecycle(record, expected_go=expected_go)
    return record


class AttemptLedger:
    """The single owner of supplied capacity and durable, pre-launch attempt charges."""

    def __init__(self, output, remaining_instances, remaining_host_seconds, timeout_s):
        if (remaining_instances < 0 or not math.isfinite(remaining_host_seconds)
                or remaining_host_seconds < 0 or not math.isfinite(timeout_s) or timeout_s <= 0):
            raise ValueError("invalid remaining allowance or timeout")
        self.path = output / "ledger.json"
        self.remaining_instances = remaining_instances
        self.remaining_host_seconds = remaining_host_seconds
        self.timeout_s = timeout_s
        self.attempts = []
        self.save()

    def snapshot(self):
        return {
            "instances_charged": len(self.attempts),
            "host_seconds_charged": sum(record["occupied_s"] for record in self.attempts),
            "remaining_instances_supplied": self.remaining_instances,
            "remaining_host_seconds_supplied": self.remaining_host_seconds,
            "per_invocation_timeout_s": self.timeout_s,
            "attempts": self.attempts,
        }

    def save(self):
        temporary = self.path.with_suffix(".tmp")
        temporary.write_text(json.dumps(self.snapshot(), indent=2, allow_nan=False) + "\n")
        temporary.replace(self.path)

    def require_capacity(self, instances=1):
        state = self.snapshot()
        if (state["instances_charged"] + instances > self.remaining_instances
                or state["host_seconds_charged"] + instances * self.timeout_s > self.remaining_host_seconds):
            raise ValueError("insufficient remaining instance/host-time allowance")

    def observe(self, binary, directory, cell, round_, profile, seed, candidate, mode,
                attempt=0, warmup_s=WARMUP_S, controller="reno", cpu_profile=False,
                platform_profile=LINUX, host_sampler=False, placement=None, expected_go=GO_VERSION):
        record = dict(cell=cell, round=round_, profile=profile, seed=seed, candidate=candidate,
                      mode=mode, attempt=attempt)
        return self.charge(record, lambda: run_observation(
            binary, directory, cell, round_, profile, seed, warmup_s=warmup_s, timeout_s=self.timeout_s,
            record=record, controller=controller, cpu_profile=cpu_profile,
            platform_profile=platform_profile, host_sampler=host_sampler,
            placement=placement, expected_go=expected_go))

    def lifecycle(self, binary, directory, candidate, controller, retired, platform_profile=LINUX,
                  placement=None, expected_go=GO_VERSION):
        record = dict(candidate=candidate, mode=LIFECYCLE, attempt=0)
        return self.charge(record, lambda: run_lifecycle(
            binary, directory, controller, retired, self.timeout_s, record, platform_profile,
            placement=placement, expected_go=expected_go))

    def charge(self, record, run):
        """Charges one attempt durably before run launches anything, and keeps the charge
        whatever run does."""
        self.require_capacity()
        record.update(status="started", occupied_s=0, started_at_unix_ns=time.time_ns())
        self.attempts.append(record)
        self.save()  # A charge exists before either role can start.
        begun = time.monotonic()
        try:
            run()
            record["status"] = "succeeded"
            return record
        except BaseException as error:
            record.update(status="failed", error=f"{type(error).__name__}: {error}")
            raise
        finally:
            record["occupied_s"] = time.monotonic() - begun
            self.save()


def check_linux_arm64_kernel(release=None):
    kernel_release = platform.release() if release is None else release
    if "linuxkit" in kernel_release.lower():
        raise RuntimeError(f"LinuxKit kernel {kernel_release!r} is Docker Desktop, not the native Linux ARM64 guest")
    return kernel_release


def check_prerequisites(system, machine, which, platform_profile=LINUX, release=None):
    if platform_profile == DARWIN:
        if (system, machine) != PROFILES[DARWIN]["host"]:
            raise RuntimeError(f"the native profile needs Darwin arm64, not {system} {machine}")
        return
    if platform_profile == LINUX_ARM64:
        if (system, machine) != PROFILES[LINUX_ARM64]["host"]:
            raise RuntimeError(f"needs Linux aarch64, not {system} {machine}")
        check_linux_arm64_kernel(release)
        if not which("taskset"):
            raise RuntimeError("taskset is required")
        return
    if system != "Linux" or machine != "x86_64":
        raise RuntimeError(f"needs Linux amd64, not {system} {machine}")
    if not which("taskset"):
        raise RuntimeError("taskset is required")


def run_campaign(binary, output, candidate, log, ledger, cells=None):
    ledger.require_capacity(len(schedule(cells)))
    results = output / "observations.jsonl"
    superseded = output / "superseded.jsonl"
    keyed = {}
    for instance in schedule(cells):
        keyed.setdefault(instance[:2], []).append(instance)
    records, reruns = [], 0
    for (cell, round_), pair in keyed.items():
        attempt = 0
        while True:
            observed = []
            for _, _, profile, seed in pair:
                quiet = wait_quiet(log)
                load_before = os.getloadavg()[0]
                record = ledger.observe(binary, output / cell / f"round{round_}" / f"attempt{attempt}" / profile,
                                        cell, round_, profile, seed, candidate, "campaign", attempt=attempt)
                record.update(attempt=attempt, candidate=candidate, quiet=quiet, load_before=load_before, load_after=os.getloadavg()[0])
                observed.append(record)
                log(f"{cell} round {round_} {profile} attempt {attempt}: foreign {record['foreign_cpu_s']:.2f} s, contaminated {record['contaminated']}")
            if not rerun_due(observed, attempt, reruns):
                break
            with superseded.open("a") as file:
                for record in observed:
                    record["rerun_cause"] = "foreign CPU over the limit"
                    file.write(json.dumps(record) + "\n")
            ledger.save()
            ledger.require_capacity(len(pair))
            reruns += 1
            attempt += 1
        records += observed
        with results.open("a") as file:
            for record in observed:
                file.write(json.dumps(record) + "\n")
        if any(record["contaminated"] for record in observed):
            raise ValueError("contaminated pair has no admitted replacement")
    return records, reruns


# The candidate checkout a Darwin run binds its binary to (#1528): by default the one
# that holds this driver, which is the protocol's $SRC.
SOURCE = Path(__file__).resolve().parents[2]


_GO_STRIPPED_ENV = ("GOROOT", "GOOS", "GOARCH", "GOARM64", "GOFLAGS", "GOEXPERIMENT", "GOTOOLCHAIN", "GOCACHEPROG")


def default_go_bin(platform_profile, go_version=GO_VERSION):
    if platform_profile == LINUX_ARM64:
        pin = A0_ARM64_TOOLCHAINS.get(go_version)
        if pin is None:
            raise ValueError(f"unsupported prepared Go pin {go_version!r}")
        return pin["go_bin"]
    return "go"


def _isolated_go_env(extra=None):
    env = {key: value for key, value in os.environ.items() if key not in _GO_STRIPPED_ENV}
    env.update(GOTOOLCHAIN="local", GOENV="off", GOWORK="off")
    if extra:
        env.update(extra)
    return env


def prepared_toolchain_identity(go_bin, platform_profile, expected_version=GO_VERSION, expected_pin=None):
    """Verify the exact A0 prepared Go executable, GOROOT, compiler and poller digests BEFORE
    invoking it with an isolated GOTOOLCHAIN=local environment (A0 consumer interface contract)."""
    pin = expected_pin
    if pin is None and platform_profile == LINUX_ARM64:
        pin = A0_ARM64_TOOLCHAINS.get(expected_version)
        if pin is None:
            raise ValueError(f"unsupported prepared Go pin {expected_version!r}")
    try:
        go_path = Path(go_bin).resolve(strict=True)
    except OSError as error:
        raise ValueError(f"prepared toolchain {go_bin!r} is missing: {error}") from error
    expected_identity = PROFILES[platform_profile]["identity"]
    if pin is not None:
        expected_go_bin = Path(pin["go_bin"])
        expected_goroot = Path(pin["goroot"])
        if go_path != expected_go_bin:
            raise ValueError(
                f"prepared toolchain {go_path} is not the A0 {expected_version} executable {expected_go_bin}; "
                "refusing alternate installation before execution"
            )
        try:
            resolved_root = expected_goroot.resolve(strict=True)
            compiler = (expected_goroot / "pkg" / "tool" / f"{expected_identity[0]}_{expected_identity[1]}" / "compile").resolve(strict=True)
            poll_fd = (expected_goroot / "src" / "internal" / "poll" / "fd_unix.go").resolve(strict=True)
        except OSError as error:
            raise ValueError(f"prepared toolchain {go_path}: missing required A0 distribution files: {error}") from error
        if resolved_root != expected_goroot:
            raise ValueError(
                f"prepared toolchain root {expected_goroot} resolves to {resolved_root}; "
                "refusing relocated A0 installation"
            )
        if not compiler.is_relative_to(expected_goroot) or not poll_fd.is_relative_to(expected_goroot):
            raise ValueError(f"prepared toolchain {go_path}: compiler or poller source resolves outside {expected_goroot}")
        go_bin_sha = hashlib.sha256(go_path.read_bytes()).hexdigest()
        compile_sha = hashlib.sha256(compiler.read_bytes()).hexdigest()
        poll_sha = hashlib.sha256(poll_fd.read_bytes()).hexdigest()
        for label, actual, want in (
            ("bin/go", go_bin_sha, pin["go_bin_sha256"]),
            ("pkg/tool/compile", compile_sha, pin["compile_sha256"]),
            ("src/internal/poll/fd_unix.go", poll_sha, pin["poll_fd_unix_sha256"]),
        ):
            if actual != want:
                raise ValueError(
                    f"prepared toolchain {go_path}: {label} sha256 {actual} "
                    f"does not match A0 {expected_version} digest {want}"
                )
    else:
        expected_goroot = None
        go_bin_sha = hashlib.sha256(go_path.read_bytes()).hexdigest()
        compile_sha = poll_sha = None

    raw = subprocess.run(
        [str(go_path), "env", "-json", "GOVERSION", "GOROOT", "GOOS", "GOARCH"],
        capture_output=True, text=True, check=True, env=_isolated_go_env(),
    ).stdout
    info = json.loads(raw)
    goversion = info.get("GOVERSION")
    goroot_str = info.get("GOROOT")
    goos, goarch = info.get("GOOS"), info.get("GOARCH")
    if goversion != expected_version:
        raise ValueError(f"prepared toolchain {go_path} reports GOVERSION {goversion!r}, want {expected_version!r}")
    if (goos, goarch) != expected_identity:
        raise ValueError(f"prepared toolchain {go_path} targets {goos}/{goarch}, want {expected_identity[0]}/{expected_identity[1]}")
    if not goroot_str:
        raise ValueError(f"prepared toolchain {go_path} reported empty GOROOT")
    if expected_goroot is not None and goroot_str != str(expected_goroot):
        raise ValueError(f"prepared toolchain {go_path} reported GOROOT {goroot_str!r}, want {str(expected_goroot)!r}")
    try:
        goroot = Path(goroot_str).resolve(strict=True)
        reported_go = (goroot / "bin" / "go").resolve(strict=True)
    except OSError as error:
        raise ValueError(f"prepared toolchain {go_path}: invalid GOROOT {goroot_str!r}: {error}") from error
    if reported_go != go_path or (expected_goroot is not None and goroot != expected_goroot):
        raise ValueError(f"prepared toolchain {go_path} does not match expected GOROOT {expected_goroot or goroot}")
    if compile_sha is None or poll_sha is None:
        try:
            compiler = (goroot / "pkg" / "tool" / f"{goos}_{goarch}" / "compile").resolve(strict=True)
            poll_fd = (goroot / "src" / "internal" / "poll" / "fd_unix.go").resolve(strict=True)
        except OSError as error:
            raise ValueError(f"prepared toolchain {go_path}: missing required compiler or poller source under {goroot}: {error}") from error
        compile_sha = hashlib.sha256(compiler.read_bytes()).hexdigest()
        poll_sha = hashlib.sha256(poll_fd.read_bytes()).hexdigest()
    return {
        "go_bin": str(go_path),
        "goroot": str(goroot),
        "goversion": goversion,
        "goos": goos,
        "goarch": goarch,
        "gotoolchain": "local",
        "go_bin_sha256": go_bin_sha,
        "compile_sha256": compile_sha,
        "poll_fd_unix_sha256": poll_sha,
    }


def _parse_go_build_info(binary, build_output):
    lines = build_output.splitlines()
    if not lines or ": " not in lines[0]:
        raise ValueError(f"{binary} carries no Go build information")
    info = {"toolchain": lines[0].rpartition(": ")[2].strip(), "path": None, "module": None, "settings": {}}
    for line in lines[1:]:
        fields = line.strip("\n").split("\t")
        if len(fields) < 3 or fields[0] != "":
            continue
        kind, value = fields[1], fields[2]
        if kind == "path":
            info["path"] = value
        elif kind == "mod":
            info["module"] = value
        elif kind == "build":
            key, separator, setting = value.partition("=")
            if not separator or key.startswith('"') or setting.startswith('"'):
                raise ValueError(f"{binary}: build setting {value!r} cannot be reproduced")
            info["settings"][key] = setting
    if not info["path"] or not info["module"]:
        raise ValueError(f"{binary} does not name its package and main module")
    return info


def _selected_arm64_build_sources(go_bin, package_dir, form, flags, environment):
    """List every main-module file the Go build/test invocation reads using the verified A0 Go binary."""
    command = ([go_bin, "list", "-deps", "-test", "-json", *flags, "."] if form == "test"
               else [go_bin, "list", "-deps", "-json", *flags, "."])
    try:
        listed = subprocess.run(
            command, cwd=package_dir, env=_isolated_go_env(environment),
            capture_output=True, text=True, check=True,
        ).stdout
    except (OSError, subprocess.CalledProcessError) as error:
        detail = getattr(error, "stderr", "") or ""
        raise ValueError(f"cannot list build sources in {package_dir}: {error}\n{detail[-2000:]}") from error
    if form == "test":
        return native_darwin.parse_go_list(listed, package_dir)
    decoder, index, files = json.JSONDecoder(), 0, set()
    while True:
        while index < len(listed) and listed[index].isspace():
            index += 1
        if index == len(listed):
            return files
        package, index = decoder.raw_decode(listed, index)
        module = package.get("Module") or {}
        if package.get("Standard") or not module.get("Main"):
            continue
        root, pkg_dir = Path(module["GoMod"]).resolve().parent, Path(package["Dir"]).resolve()
        for field in candidate_binding.GO_LIST_FILE_FIELDS:
            files.update(
                path for path in (pkg_dir / name for name in package.get(field) or ())
                if path.is_relative_to(root)
            )
        files.update(path for path in (root / "go.mod", root / "go.sum") if path.exists())


@dataclass(frozen=True)
class BoundArm64Binary:
    """In-memory result of bind_linux_arm64_binary: serialized binding metadata separate
    from the live caller-staged executable path (None in verification-only mode)."""
    binding: dict
    launch_path: Optional[str] = None


def bind_linux_arm64_binary(source, candidate, binary, toolchain, source_identity=None, stage_dir=None):
    """Bind a prebuilt Linux ARM64 binary (test or build) to the clean candidate checkout by
    verifying every selected main-module input is a regular file in the recorded commit tree,
    rebuilding its recorded package with the verified absolute A0 Go executable, and requiring
    a byte-identical SHA-256 digest before output creation or role launch. Returns
    BoundArm64Binary(binding=..., launch_path=...); when stage_dir is provided, the verified
    executable is retained there and returned as launch_path so the caller launches those
    verified bytes directly, whereas verification-only mode (stage_dir=None) cleans up its
    temporary directory and returns launch_path=None."""
    source_path = Path(source).resolve(strict=True)
    before = source_identity if source_identity is not None else linux_source_identity(source_path, candidate)
    go_bin = toolchain["go_bin"]
    binary_path = Path(binary["path"]).resolve(strict=True)
    digest = binary["sha256"]
    info = _parse_go_build_info(binary_path, binary["build_info"])
    if info["toolchain"] != toolchain["goversion"]:
        raise ValueError(f"{binary_path}: built with {info['toolchain']}, want {toolchain['goversion']}")

    with contextlib.ExitStack() as temp_stack:
        gocache_dir = temp_stack.enter_context(tempfile.TemporaryDirectory(prefix="arm64-candidate-gocache-"))
        gocache_env = {"GOCACHE": gocache_dir}
        listed = subprocess.run(
            [go_bin, "list", "-m", "-f", "{{.Path}}\t{{.Dir}}"],
            cwd=source_path, env=_isolated_go_env(gocache_env), capture_output=True, text=True, check=True,
        ).stdout.strip().split("\t")
        if len(listed) != 2 or Path(listed[1]).resolve() != source_path:
            raise ValueError(f"source checkout {source_path} is not the root of its main module")
        module = listed[0]
        package, form, flags, environment = candidate_binding.rebuild_plan(binary_path, info, module)
        if environment.get("GOOS") != "linux" or environment.get("GOARCH") != "arm64":
            raise ValueError(f"{binary_path}: recorded target {environment.get('GOOS')}/{environment.get('GOARCH')} is not linux/arm64")

        build_env = environment | gocache_env
        package_dir = source_path / package[len(module) + 1:] if package != module else source_path
        selected = _selected_arm64_build_sources(go_bin, package_dir, form, flags, build_env)
        recorded = candidate_binding.tree_paths(source_path, before["tree"])
        regular = candidate_binding.regular_files(source_path, before["tree"])
        candidate_binding.check_build_sources(selected, recorded)
        candidate_binding.check_regular_sources(binary_path, selected, regular)

        if stage_dir is not None:
            stage_root = Path(stage_dir).resolve()
            stage_root.mkdir(parents=True, exist_ok=True)
            rebuilt_path = stage_root / binary_path.name
        else:
            rebuilt_path = Path(temp_stack.enter_context(tempfile.TemporaryDirectory(prefix="arm64-candidate-bind-"))) / binary_path.name
        command = ([go_bin, "test", "-c", *flags, "-o", str(rebuilt_path), package] if form == "test"
                   else [go_bin, "build", *flags, "-o", str(rebuilt_path), package])
        try:
            subprocess.run(command, cwd=source_path, env=_isolated_go_env(build_env), capture_output=True, text=True, check=True)
        except (OSError, subprocess.CalledProcessError) as error:
            rebuilt_path.unlink(missing_ok=True)
            detail = getattr(error, "stderr", "") or ""
            raise ValueError(f"{binary_path}: candidate rebuild of {package} failed: {error}\n{detail[-2000:]}") from error
        rebuilt_sha = hashlib.sha256(rebuilt_path.read_bytes()).hexdigest()
        if rebuilt_sha != digest:
            rebuilt_path.unlink(missing_ok=True)
            raise ValueError(
                f"{binary_path} (sha256 {digest}) does not match a clean candidate rebuild of {package} "
                f"at {candidate} with {toolchain['goversion']} (rebuilt sha256 {rebuilt_sha})"
            )
        after = linux_source_identity(source_path, candidate)
        if after != before:
            rebuilt_path.unlink(missing_ok=True)
            raise ValueError(f"source checkout {source_path} changed while binding {binary_path}")
    return BoundArm64Binary(
        binding={
            "method": ARM64_BIND_METHOD,
            "package": package,
            "form": form,
            "toolchain": toolchain["goversion"],
            "go_bin": go_bin,
            "settings": dict(info["settings"]),
            "sha256": digest,
            "rebuild": candidate_binding.REBUILD,
        },
        launch_path=str(rebuilt_path) if stage_dir is not None else None,
    )


def check_elf64_le(path, expected_machine):
    """Require a 64-bit little-endian ELF executable with the expected e_machine."""
    header = Path(path).read_bytes()[:64]
    if len(header) < 20:
        raise ValueError(f"{path}: truncated binary; expected ELF64 little-endian machine {expected_machine}")
    magic, ei_class, ei_data, _, e_machine = struct.unpack_from("<4sBB10xHH", header, 0)
    if magic != b"\x7fELF" or ei_class != 2 or ei_data != 1 or e_machine != expected_machine:
        raise ValueError(
            f"{path}: expected ELF64 little-endian machine {expected_machine}, "
            f"got magic={magic!r} class={ei_class} data={ei_data} machine={e_machine}"
        )
    return e_machine


def binary_identity(binary, go_bin="go", platform_profile=None, expected_version=GO_VERSION):
    path = Path(binary).resolve(strict=True)
    elf_machine = None
    if platform_profile in ELF_MACHINES:
        elf_machine = check_elf64_le(path, ELF_MACHINES[platform_profile])
    if go_bin == "go" and platform_profile is None and expected_version == GO_VERSION:
        build = subprocess.run(["go", "version", "-m", str(path)], capture_output=True, text=True, check=True).stdout
    else:
        build = subprocess.run(
            [str(go_bin), "version", "-m", str(path)],
            capture_output=True, text=True, check=True, env=_isolated_go_env(),
        ).stdout
    lines = build.splitlines()
    if not lines or not lines[0].endswith(": " + expected_version):
        raise ValueError(f"binary must be built with {expected_version}")
    if platform_profile is not None:
        settings = {}
        for line in lines[1:]:
            fields = line.split("\t")
            if len(fields) >= 3 and fields[1] == "build" and "=" in fields[2]:
                key, _, value = fields[2].partition("=")
                settings[key] = value
        expected_goos, expected_goarch = PROFILES[platform_profile]["identity"]
        if settings.get("GOOS") != expected_goos or settings.get("GOARCH") != expected_goarch:
            raise ValueError(
                f"binary targets {settings.get('GOOS')}/{settings.get('GOARCH')}, "
                f"want {expected_goos}/{expected_goarch}"
            )
    result = {"path": str(path), "sha256": hashlib.sha256(path.read_bytes()).hexdigest(), "build_info": build}
    if elf_machine is not None:
        result["elf_machine"] = elf_machine
    return result


def linux_kernel_package(release):
    """Query the installed Ubuntu/Debian kernel package state and version, or None if unavailable."""
    dpkg = shutil.which("dpkg-query")
    if not dpkg:
        return None
    proc = subprocess.run(
        [dpkg, "-W", "-f=${db:Status-Status} ${Version}", f"linux-image-{release}"],
        capture_output=True, text=True, check=False,
    )
    if proc.returncode != 0 or not proc.stdout.strip():
        return None
    return proc.stdout.strip()


def linux_package_versions(packages=tuple(A0_VENUE_PACKAGES)):
    """Query installed Ubuntu/Debian package state and version for each named package."""
    results = {pkg: None for pkg in packages}
    dpkg = shutil.which("dpkg-query")
    if not dpkg or not packages:
        return results
    proc = subprocess.run(
        [dpkg, "-W", "-f=${Package}\t${db:Status-Status} ${Version}\n", *packages],
        capture_output=True, text=True, check=False,
    )
    for line in proc.stdout.splitlines():
        pkg, sep, status_ver = line.partition("\t")
        if sep and pkg in results and status_ver.strip():
            results[pkg] = status_ver.strip()
    return results


def linux_venue_identity(available_cpus=None, host_venue=None):
    """Capture native Linux guest identity, compare against A0's bound guest fields and
    package inventory, and optionally link host-side lima.yaml / cloud-config.yaml digests.
    Missing guest or host evidence is reported explicitly as unbound/drift rather than
    claiming A0 applicability."""
    release = check_linux_arm64_kernel()
    os_release = {}
    os_release_path = Path("/etc/os-release")
    if os_release_path.exists():
        for line in os_release_path.read_text(errors="replace").splitlines():
            if "=" in line and not line.lstrip().startswith("#"):
                key, _, val = line.partition("=")
                os_release[key.strip()] = val.strip().strip('"')
    cloud_serial = None
    build_info_path = Path("/etc/cloud/build.info")
    if build_info_path.exists():
        for line in build_info_path.read_text(errors="replace").splitlines():
            if line.startswith("serial:"):
                cloud_serial = line.split(":", 1)[1].strip()
                break
    kernel_pkg = linux_kernel_package(release)
    packages = linux_package_versions(tuple(A0_VENUE_PACKAGES))
    cpus = list(available_linux_cpus() if available_cpus is None else available_cpus)
    observed_guest = {
        "kernel_release": release,
        "kernel_package": kernel_pkg,
        "os_pretty_name": os_release.get("PRETTY_NAME"),
        "cloud_image_serial": cloud_serial,
        "available_cpus": cpus,
    }
    guest_drift = []
    for field, actual in observed_guest.items():
        expected = A0_VENUE_IDENTITY[field]
        if actual != expected:
            guest_drift.append(f"{field}: observed {actual!r}, A0 {expected!r}")
    for pkg, expected in A0_VENUE_PACKAGES.items():
        actual = packages.get(pkg)
        if actual != expected:
            guest_drift.append(f"package {pkg}: observed {actual!r}, A0 {expected!r}")

    host_record = None
    host_drift = []
    if host_venue is not None:
        if isinstance(host_venue, (str, Path)):
            host_record = read_json(host_venue, f"host venue receipt {host_venue}")
        elif isinstance(host_venue, dict):
            host_record = dict(host_venue)
        else:
            raise ValueError("host venue receipt must be a JSON file path or dict")
        for field in ("lima_yaml_sha256", "cloud_config_yaml_sha256"):
            actual = host_record.get(field)
            expected = A0_VENUE_IDENTITY[field]
            if actual != expected:
                host_drift.append(f"{field}: observed {actual!r}, A0 {expected!r}")

    a0_guest_match = not guest_drift
    a0_host_match = host_record is not None and not host_drift
    if a0_guest_match and a0_host_match:
        applicability = "bound"
    elif a0_guest_match and host_record is None:
        applicability = "guest-only-unbound-host"
    else:
        applicability = "drift"

    venue = {
        "uname": " ".join(platform.uname()),
        "kernel_release": release,
        "kernel_package": kernel_pkg,
        "machine": platform.machine(),
        "os_pretty_name": os_release.get("PRETTY_NAME"),
        "os_version_id": os_release.get("VERSION_ID"),
        "cloud_image_serial": cloud_serial,
        "available_cpus": cpus,
        "packages": packages,
        "host_venue": host_record,
        "a0_guest_match": a0_guest_match,
        "a0_host_match": a0_host_match,
        "a0_applicability": applicability,
        "a0_drift": guest_drift + host_drift,
    }
    return venue


def linux_source_identity(source, candidate):
    """Read-only git source checkout identity requiring a clean working tree (via private
    index snapshot, catching assume-unchanged edits as well as porcelain status) at the
    candidate SHA."""
    source_path = Path(source).resolve(strict=True)
    snap = candidate_binding.snapshot(source_path)
    if snap["commit"] != candidate:
        raise ValueError(f"source checkout {source_path} is at {snap['commit']}, not candidate {candidate}")
    if not snap["clean"] or snap["tree"] != snap["head_tree"]:
        raise ValueError(f"source checkout {source_path} is not clean: working tree differs from HEAD")
    return {"commit": snap["commit"], "tree": snap["tree"], "head_tree": snap["head_tree"], "clean": True}


# MP-MAC #1569 (protocol D12 A): the Darwin X11 verdict, computed read-only from the
# accepted attempt of each protocol round N. Only the two arm records in each attempt's
# diagnostic.jsonl are inputs; summary.json embeds copies and is never read.
VERDICT_SCHEMA = "mp-mac-x11-verdict/1"
VERDICT_ROUNDS = (1, 2, 3)
VERDICT_FILES = ("diagnostic.jsonl", "identity.json")
DARWIN_JUDGED = ("protocol X11 (D12 A): R18's judge_cell arithmetic, unchanged, over the accepted attempt of "
                 "rounds 1-3 paired by N; Darwin memory in normalized bytes")
DARWIN_BBR_NOT_JUDGED = ("BBR ordinary-cost ratios are reported with judged false; the owner disposes BBR "
                         "primary/backup and aggregate cost on the exact results")


def read_json_line(text, where):
    """One verdict input: a finite JSON object, or a refusal naming where it was read."""
    def reject_nonfinite(value):
        raise ValueError(f"{where}: nonfinite JSON number {value}")
    try:
        value = json.loads(text, parse_constant=reject_nonfinite)
    except json.JSONDecodeError as error:
        raise ValueError(f"unreadable {where}: {error}") from error
    if not isinstance(value, dict):
        raise ValueError(f"{where} is not a JSON object")
    return value


def read_json(path, where):
    try:
        text = Path(path).read_text()
    except OSError as error:
        raise ValueError(f"unreadable {where}: {error}") from error
    return read_json_line(text, where)


def check_bound(binary, source, candidate, where, name):
    """Refuse, naming where, a recorded binary ({path, sha256, build_info, binding}) whose
    #1528 binding and source snapshot are not bind()'s record of it at the candidate (#1576)."""
    binary = binary if isinstance(binary, dict) else {}
    candidate_binding.check_binding(source, binary.get("binding"), binary.get("sha256"), candidate, where, name)


def file_input(path):
    return {"path": str(path), "sha256": hashlib.sha256(Path(path).read_bytes()).hexdigest()}


def read_cost_attempt(n, directory):
    """One round's accepted attempt: its identity and exactly one revalidated record per arm."""
    where = f"round {n} attempt {directory}"
    identity = read_json(directory / "identity.json", f"{where} identity.json")
    try:
        lines = (directory / "diagnostic.jsonl").read_text().splitlines()
    except OSError as error:
        raise ValueError(f"{where}: unreadable diagnostic.jsonl: {error}") from error
    records = [read_json_line(line, f"{where} diagnostic.jsonl") for line in lines if line.strip()]
    if sorted(record.get("profile") for record in records) != sorted((CONTROL, OPTED_IN)):
        raise ValueError(f"{where}: diagnostic.jsonl needs exactly one unregistered and one opted-in arm record")
    if identity.get("platform_profile") != DARWIN:
        raise ValueError(f"{where}: the verdict reads darwin-arm64 attempts only")
    if identity.get("mode") != "diagnostic" or not isinstance(identity.get("cells"), list) or len(identity["cells"]) != 1:
        raise ValueError(f"{where}: not a one-cell diagnostic attempt")
    if identity.get("cpu_profile") is not False:
        raise ValueError(f"{where}: CPU profiling makes timings attribution-only")
    check_bound(identity.get("binary"), identity.get("source"), identity.get("candidate"), f"{where} identity.json", "binary")
    pair = {}
    for record in records:
        for key, expected in (("platform_profile", DARWIN), ("mode", "diagnostic"), ("candidate", identity.get("candidate")),
                              ("cell", identity["cells"][0]), ("controller", identity.get("controller")),
                              ("status", "succeeded"), ("cpu_profile", False)):
            if record.get(key) != expected:
                raise ValueError(f"{where}: {record.get('profile')} record {key} {record.get(key)!r} is not {expected!r}")
        try:
            check_observation(record)
        except (KeyError, TypeError, AttributeError) as error:
            raise ValueError(f"{where}: malformed {record.get('profile')} record in diagnostic.jsonl: {error!r}") from error
        pair[record["profile"]] = record
    return identity, (pair[CONTROL], pair[OPTED_IN])


def cost_verdict(attempts):
    """The X11 verdict record for one controller and cell, from {N: attempt directory}."""
    if sorted(attempts) != list(VERDICT_ROUNDS):
        raise ValueError(f"the verdict needs the accepted attempt of rounds 1, 2 and 3 exactly, not {sorted(attempts)}")
    # Every diagnostic invocation records internal round 0, so only the directory tells
    # one round's attempt from another's. Its identity is the file system's, not its
    # spelling: a case-insensitive volume names one directory many ways.
    seen = {}
    for n in VERDICT_ROUNDS:
        try:
            status = os.stat(attempts[n])
        except OSError as error:
            raise ValueError(f"round {n} attempt {attempts[n]} is unreadable: {error}") from error
        if (status.st_dev, status.st_ino) in seen:
            raise ValueError(f"round {n} attempt {attempts[n]} is round {seen[status.st_dev, status.st_ino]}'s attempt; "
                             "each round needs its own")
        seen[status.st_dev, status.st_ino] = n
    identities, rounds, inputs = {}, [], []
    for n in VERDICT_ROUNDS:
        directory = Path(attempts[n])
        identity, pair = read_cost_attempt(n, directory)
        identities[n] = identity
        rounds.append(pair)
        inputs.append({"round": n, "attempt": str(directory),
                       "files": {name: file_input(directory / name) for name in VERDICT_FILES}})
    first = identities[1]
    shared = {"candidate": lambda i: i.get("candidate"), "binary sha256": lambda i: i["binary"].get("sha256"),
              "controller": lambda i: i.get("controller"), "cell": lambda i: i["cells"][0]}
    for name, read in shared.items():
        values = {n: read(identity) for n, identity in identities.items()}
        if len(set(map(json.dumps, values.values()))) != 1:
            raise ValueError(f"the rounds do not share one {name}: {values}")
    controller, cell = first["controller"], first["cells"][0]
    judged = controller == "reno"
    result = judge_cell(cell, rounds, DARWIN, round_numbers=VERDICT_ROUNDS)
    verdict = {
        "schema": VERDICT_SCHEMA, "platform_profile": DARWIN, "controller": controller, "cell": cell, "mode": "diagnostic",
        "candidate": first["candidate"], "binary_sha256": first["binary"]["sha256"], "source": first["source"],
        "inputs": inputs, "judged": judged,
        "passed": result["passed"] if judged else None,
        "failures": result["failures"] if judged else [],
        "judgment": DARWIN_JUDGED if judged else DARWIN_BBR_NOT_JUDGED,
        # Reported, not decided: attempt selection and contamination belong to Q2's receipt.
        "host_activity": {str(n): {record["profile"]: record["host_activity"]["status"] for record in pair}
                          for n, pair in zip(VERDICT_ROUNDS, rounds)},
        "workload_failures": {str(n): [failure for record in pair for failure in workload_failures(record)]
                              for n, pair in zip(VERDICT_ROUNDS, rounds)},
    }
    if judged:
        verdict["diagnostic"] = result
    else:
        verdict["observations"] = {key: value for key, value in result.items() if key not in ("passed", "failures")}
    return verdict


def parse_attempts(parser, values, key):
    attempts = {}
    for value in values or ():
        name, separator, directory = value.partition("=")
        if not separator or not directory:
            parser.error(f"--attempt takes KEY=DIR, not {value!r}")
        try:
            name = key(name)
        except ValueError:
            parser.error(f"--attempt key {name!r} is not valid")
        if name in attempts:
            parser.error(f"--attempt {name} is given twice")
        attempts[name] = Path(directory)
    return attempts


def verdict_main(argv):
    parser = argparse.ArgumentParser(description="Read-only Darwin X11 ordinary-cost verdict (MP-MAC #1569, protocol D12 A)")
    parser.add_argument("--verdict", action="store_true", required=True)
    parser.add_argument("--platform-profile", choices=sorted(PROFILES), required=True)
    parser.add_argument("--attempt", action="append", metavar="N=DIR",
                        help="the accepted $N/a$A attempt directory of round N; exactly N = 1, 2 and 3")
    parser.add_argument("--output", required=True, type=Path, help="a new directory for verdict.json")
    args = parser.parse_args(argv)
    if args.platform_profile != DARWIN:
        raise ValueError("the verdict mode judges darwin-arm64 attempts only; Linux keeps R18's campaign summary")
    verdict = cost_verdict(parse_attempts(parser, args.attempt, int))
    args.output.mkdir(parents=True, exist_ok=False)
    (args.output / "verdict.json").write_text(json.dumps(verdict, indent=2, allow_nan=False) + "\n")
    print(json.dumps({key: verdict[key] for key in ("controller", "cell", "judged", "passed", "failures")}))
    if verdict["judged"]:
        return 0 if verdict["passed"] else 1
    return 0 if not any(verdict["workload_failures"].values()) else 1


def main(argv=None):
    argv = sys.argv[1:] if argv is None else argv
    if "--verdict" in argv:
        return verdict_main(argv)
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--controller", choices=("reno", "bbrv3"), default="reno",
                        help="BBR runs the same workloads in smoke or diagnostic mode; the campaign stays Reno")
    parser.add_argument("--platform-profile", choices=sorted(PROFILES), default=LINUX,
                        help="darwin-arm64 and linux-arm64 record smoke/diagnostic observations without a verdict")
    parser.add_argument("--host-sampler", choices=("none", "powermetrics"), default="none",
                        help="darwin-arm64 only: optional powermetrics plist host activity; needs privilege the driver never acquires")
    parser.add_argument("--cpu-profile", action="store_true",
                        help="profile both diagnostic roles; timings are attribution-only, not qualification")
    parser.add_argument("--candidate", required=True, help="the exact 40-character product commit under measurement")
    parser.add_argument("--binary", required=True, help="the test binary built with -tags ordinarycost")
    parser.add_argument("--output", required=True, type=Path)
    parser.add_argument("--source", type=Path,
                        help="darwin-arm64 / linux-arm64: clean candidate checkout for source attribution; "
                             "default: the checkout holding this driver")
    parser.add_argument("--go-bin",
                        help="linux-arm64: path to the prepared A0 Go executable invoked with GOTOOLCHAIN=local")
    parser.add_argument("--go-version", choices=PREPARED_GO_VERSIONS, default=GO_VERSION,
                        help="linux-arm64: expected prepared Go toolchain pin (default: go1.27.4)")
    parser.add_argument("--host-venue-receipt", type=Path,
                        help="linux-arm64: optional JSON file supplying host-side lima_yaml_sha256 and cloud_config_yaml_sha256 for A0 venue binding")
    parser.add_argument("--server-cpus", help="linux-arm64 only: explicit CPU list for the server role (e.g. 0-3)")
    parser.add_argument("--client-cpus", help="linux-arm64 only: explicit CPU list for the client role (e.g. 4-7)")
    parser.add_argument("--counter-cpus", help="linux-arm64 only: explicit CPU list for /proc/schedstat and ksoftirqd counters")
    parser.add_argument("--remaining-instances", required=True, type=int)
    parser.add_argument("--remaining-host-seconds", required=True, type=float)
    parser.add_argument("--timeout-seconds", required=True, type=float, help="maximum reserved duration per observation, including setup/cleanup")
    parser.add_argument("--revalidate-cell", action="append", choices=sorted(CELLS),
                        help="campaign only: rerun just this affected cell of the Reno inventory; repeatable")
    parser.add_argument("--cause", help="the concrete source change that affects each --revalidate-cell")
    modes = parser.add_mutually_exclusive_group()
    every_cell = sorted(set(CELLS) | set(NATIVE_CELLS))
    modes.add_argument("--smoke-cell", choices=every_cell, help="one short diagnostic pair; never counted campaign evidence")
    modes.add_argument("--diagnostic-cell", choices=every_cell, help="one 10s/60s diagnostic pair; never counted campaign evidence")
    modes.add_argument("--lifecycle-memory", action="store_true",
                       help="one negotiated idle/backup/retired memory observation through public admission; readiness only")
    parser.add_argument("--retired-lifecycle", choices=LIFECYCLE_RETIRED,
                        help="--lifecycle-memory only: the one qualifying retirement state to sample")
    args = parser.parse_args(argv)
    if args.lifecycle_memory != bool(args.retired_lifecycle):
        parser.error("--lifecycle-memory and --retired-lifecycle go together")
    if args.lifecycle_memory:
        if not PROFILES[args.platform_profile]["negotiated_multipath"]:
            parser.error(f"negotiated lifecycle memory needs public multipath admission, which {args.platform_profile} does not have")
        if args.cpu_profile or args.revalidate_cell or args.host_sampler != "none":
            parser.error("--lifecycle-memory takes no CPU profile, revalidation or host sampler")
    native = args.platform_profile == DARWIN
    arm64 = args.platform_profile == LINUX_ARM64
    cell_choice = args.smoke_cell or args.diagnostic_cell
    if cell_choice and cell_choice not in PROFILES[args.platform_profile]["cells"]:
        parser.error(f"{cell_choice} is not in the {args.platform_profile} inventory")
    if native and not (cell_choice or args.lifecycle_memory):
        parser.error("the native profile records smoke, diagnostic or lifecycle-memory observations; "
                     "Q1 selects any campaign protocol")
    if arm64 and not (cell_choice or args.lifecycle_memory):
        parser.error("linux-arm64 records smoke, diagnostic or lifecycle-memory observations; "
                     "Q1 selects any campaign protocol")
    if args.host_sampler != "none" and not native:
        parser.error("--host-sampler belongs to the native profile")
    if args.source is not None and not (native or arm64):
        parser.error("--source belongs to darwin-arm64 or linux-arm64")
    if args.go_bin is not None and not arm64:
        parser.error("--go-bin belongs to the linux-arm64 profile")
    if args.go_version != GO_VERSION and not arm64:
        parser.error("--go-version belongs to the linux-arm64 profile")
    if args.host_venue_receipt is not None and not arm64:
        parser.error("--host-venue-receipt belongs to the linux-arm64 profile")
    if (args.server_cpus is not None or args.client_cpus is not None or args.counter_cpus is not None) and not arm64:
        parser.error("--server-cpus, --client-cpus and --counter-cpus belong to the linux-arm64 profile")
    check_prerequisites(platform.system(), platform.machine(), shutil.which, args.platform_profile)
    if len(args.candidate) != 40 or any(c not in "0123456789abcdef" for c in args.candidate):
        parser.error("--candidate must be a full lowercase commit SHA")
    if args.controller == "bbrv3" and not cell_choice and not args.lifecycle_memory:
        parser.error("BBR runs smoke or diagnostic cells; the campaign inventory stays Reno")
    if args.cpu_profile and not cell_choice:
        parser.error("CPU profiling requires diagnostic or smoke mode")
    if args.revalidate_cell and cell_choice:
        parser.error("--revalidate-cell selects campaign cells")
    if bool(args.revalidate_cell) != bool(args.cause):
        parser.error("--revalidate-cell and --cause go together")
    placement = resolve_linux_placement(args.platform_profile, args.server_cpus, args.client_cpus, args.counter_cpus)
    toolchain = None
    venue = None
    arm64_source = None
    with contextlib.ExitStack() as run_stack:
        if arm64:
            go_bin = args.go_bin or default_go_bin(LINUX_ARM64, args.go_version)
            toolchain = prepared_toolchain_identity(go_bin, LINUX_ARM64, expected_version=args.go_version)
            verified_go = toolchain["go_bin"]
            venue = linux_venue_identity(placement["available_cpus"], host_venue=args.host_venue_receipt)
            source_path = args.source or SOURCE
            arm64_source = linux_source_identity(source_path, args.candidate)
            binary = binary_identity(args.binary, go_bin=verified_go, platform_profile=LINUX_ARM64, expected_version=args.go_version)
            stage_dir = Path(run_stack.enter_context(tempfile.TemporaryDirectory(prefix="arm64-bound-bin-"))) / "fixture"
            arm64_bound = bind_linux_arm64_binary(
                source_path, args.candidate, binary, toolchain,
                source_identity=arm64_source, stage_dir=stage_dir,
            )
            if not arm64_bound.launch_path:
                raise ValueError(f"{binary['path']}: ARM64 candidate binding returned no staged launch path")
            binary["binding"] = arm64_bound.binding
            launch_binary = str(arm64_bound.launch_path)
        else:
            binary = binary_identity(args.binary)
            launch_binary = binary["path"]
        if native:
            # Before any output or launch, and outside the ledger and every timeout (#1528).
            bound = candidate_binding.bind(args.source or SOURCE, args.candidate, {"binary": binary["path"]})
            binary["binding"] = bound["bindings"]["binary"]
        args.output.mkdir(parents=True, exist_ok=False)
        mode = ("smoke" if args.smoke_cell else "diagnostic" if args.diagnostic_cell
                else LIFECYCLE if args.lifecycle_memory else "campaign")
        warmup = 2 if mode == "smoke" else WARMUP_S
        identity = {
            "candidate": args.candidate, "binary": binary, "controller": args.controller,
            "platform_profile": args.platform_profile,
            "cpu_profile": args.cpu_profile, "timing_eligible": not args.cpu_profile,
            "comparator": {"candidate": args.candidate, "binary_sha256": binary["sha256"], "profile": CONTROL},
            "kernel": platform.platform(), "uname": " ".join(platform.uname()), "go": args.go_version,
            "warmup_s": warmup, "window_s": WINDOW_S, "base_seed": BASE_SEED, "mode": mode,
            "cells": [cell_choice] if (native or arm64) else schedule_cells(args.revalidate_cell), "revalidation_cause": args.cause,
            "remaining_instances": args.remaining_instances, "remaining_host_seconds": args.remaining_host_seconds,
            "per_invocation_timeout_s": args.timeout_seconds, "metric_boundaries": METRIC_BOUNDARIES,
        }
        if args.lifecycle_memory:
            # No window, seed or ordinary comparator: the record's own phases carry its baseline.
            for key in ("comparator", "warmup_s", "window_s", "base_seed"):
                del identity[key]
            identity.update(cells=[], workload=LIFECYCLE, retired_lifecycle=args.retired_lifecycle,
                            lifecycle_phases=LIFECYCLE_PHASES, lifecycle_boundaries=LIFECYCLE_BOUNDARIES)
        if native:
            identity.update(macos=platform.mac_ver()[0], pinning="none: Darwin offers no CPU affinity",
                            host_sampler=args.host_sampler, source=bound["source"])
        elif arm64:
            identity.update(server_cpus=placement["server_cpus"], client_cpus=placement["client_cpus"],
                            counter_cpus=placement["counter_cpus"], cpu_placement=placement,
                            toolchain=toolchain, venue=venue, source=arm64_source)
        else:
            identity.update(server_cpus=placement["server_cpus"], client_cpus=placement["client_cpus"],
                            fixture_cpus_and_siblings=placement["counter_cpus"])
        (args.output / "identity.json").write_text(json.dumps(identity, indent=2) + "\n")

        def log(message):
            line = f"{time.strftime('%H:%M:%S')} {message}"
            print(line, flush=True)
            with (args.output / "campaign.log").open("a") as file:
                file.write(line + "\n")

        def interrupt_on_sigterm(signum, frame):
            # Use the same unwind path as an operator interrupt: reap roles, then persist charges.
            raise KeyboardInterrupt("SIGTERM")

        previous_sigterm = signal.signal(signal.SIGTERM, interrupt_on_sigterm)
        ledger = None
        summary = {"passed": False, "mode": mode, "campaign_complete": False, "metric_boundaries": METRIC_BOUNDARIES,
                   "controller": args.controller, "cpu_profile": args.cpu_profile, "timing_eligible": not args.cpu_profile,
                   "platform_profile": args.platform_profile}
        try:
            ledger = AttemptLedger(args.output, args.remaining_instances, args.remaining_host_seconds, args.timeout_seconds)
            if mode == LIFECYCLE:
                if args.timeout_seconds < LIFECYCLE_TIMEOUT_S:
                    raise ValueError(f"a lifecycle observation needs at least {LIFECYCLE_TIMEOUT_S} s")
            elif args.timeout_seconds < SETUP_S + warmup + WINDOW_S + 10:
                raise ValueError("timeout does not cover setup, warmup, window and fixture cleanup")
            if mode == LIFECYCLE:
                # One attempt, no rerun: a failed observation fails the run.
                record = ledger.lifecycle(launch_binary, args.output / LIFECYCLE, args.candidate,
                                          args.controller, args.retired_lifecycle, args.platform_profile,
                                          placement=placement, expected_go=args.go_version)
                with (args.output / f"{LIFECYCLE}.jsonl").open("a") as file:
                    file.write(json.dumps(record) + "\n")
                summary.update(passed=True, judged=False, judgment=LIFECYCLE_NOT_JUDGED,
                               retired_lifecycle=args.retired_lifecycle,
                               go_heap_live={sample["phase"]: sample["go_heap_live"]["value"]
                                             for sample in record["client"]["samples"]})
            elif mode == "campaign":
                records, reruns = run_campaign(launch_binary, args.output, args.candidate, log, ledger,
                                               args.revalidate_cell)
                summary.update(summarize(records, args.revalidate_cell), reruns=reruns,
                               campaign_complete=True, selected_cells=schedule_cells(args.revalidate_cell))
            else:
                cell = cell_choice
                profiles = [CONTROL, OPTED_IN]
                ledger.require_capacity(len(profiles))
                records = []
                for profile in profiles:
                    if native:
                        quiet = {"available": False, "reason": "no quiet-host test on the native profile"}
                    elif arm64:
                        quiet = {"available": False, "reason": "no historical quiet-host wait on linux-arm64; Q1 selects any host-activity protocol"}
                    else:
                        quiet = wait_quiet(log) if placement["counter_cpus"] == FIXTURE_CPUS else wait_quiet(log, counter_cpus=placement["counter_cpus"])
                    record = ledger.observe(launch_binary, args.output / cell / profile, cell, 0,
                                            profile, BASE_SEED, args.candidate, mode, warmup_s=warmup,
                                            controller=args.controller, cpu_profile=args.cpu_profile,
                                            platform_profile=args.platform_profile,
                                            host_sampler=args.host_sampler == "powermetrics",
                                            placement=placement, expected_go=args.go_version)
                    record["quiet"] = quiet
                    records.append(record)
                    with (args.output / f"{mode}.jsonl").open("a") as file:
                        file.write(json.dumps(record) + "\n")
                if native or arm64:
                    # Every record already passed check_observation; there is no threshold verdict,
                    # but a failed workload fails the semantic smoke.
                    failures = [failure for record in records for failure in workload_failures(record)]
                    summary.update(passed=not failures, judged=False,
                                   judgment=NATIVE_NOT_JUDGED if native else ARM64_NOT_JUDGED,
                                   observations=len(records), workload_failures=failures)
                else:
                    verdict = judge_cell(cell, [tuple(records)])
                    contaminated = sum(r["contaminated"] for r in records)
                    judged = args.controller == "reno" or cell == "stateless-pressure"
                    summary.update(judged=judged, contaminated_observations=contaminated)
                    if judged:
                        summary.update(passed=verdict["passed"] and not contaminated, diagnostic=verdict)
                    else:
                        # Ratios only: no threshold outcome is reported, but a failed transfer fails.
                        failures = [failure for record in records for failure in workload_failures(record)]
                        observations = {k: v for k, v in verdict.items() if k not in ("passed", "failures")}
                        summary.update(passed=not failures and not contaminated, judgment=BBR_NOT_JUDGED,
                                       observations=observations, workload_failures=failures)
        except (Exception, KeyboardInterrupt) as error:
            summary.update(passed=False, error=f"{type(error).__name__}: {error}")
        finally:
            signal.signal(signal.SIGTERM, previous_sigterm)
            if ledger:
                ledger.save()
                summary.update(ledger.snapshot())
            (args.output / "summary.json").write_text(json.dumps(summary, indent=2, allow_nan=False) + "\n")
        log(f"done: mode {mode}, passed {summary['passed']}, charged {summary.get('instances_charged', 0)}")
        return 0 if summary["passed"] else 1


if __name__ == "__main__":
    sys.exit(main())
