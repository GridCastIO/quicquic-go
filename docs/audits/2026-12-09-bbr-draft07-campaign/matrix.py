#!/usr/bin/env python3
"""Finite #1809 order on minimax; observations run sequentially, never concurrently.

Adapted from #808's readiness matrix.py (itself #739's, which kept #736's
arms, rotation and #738's quiet-host gate). Kept verbatim: host_facts,
wait_quiet (#738's gate: 60 s with the fixture cores and their SMT siblings
under 0.05 cores mean and 0.30 peak, giving up after six hours) and
the rerun rule (one same-seed rerun of a contaminated or unusable block under a
separate observation root, `observations-rerun`, so no original is replaced).
Recorded changes:
- Arms are `before` and `after`, both BBRv3 (run.py's fixture binaries).
- Stages are the four #1809 conditions (run.CONDITIONS), five pairs each, one
  pair per block, stream only. rotated() alternates the order: odd pairs run
  before then after, even pairs after then before. The copied rotated() also
  reversed even blocks, which over two arms cancels the rotation, so the
  December 10 campaign ran before first in every pair (PR #1816 RAS C-004);
  the reversal is removed.
- `order <stage>` reruns the even pairs in the registered after-first order,
  same seeds, under a separate root, `observations-order`; analyze.py uses
  them for those pairs and keeps the before-first originals. `order <stage>
  <pair>` is the one same-seed rerun of a contaminated or unusable order pair,
  under `observations-order-rerun`. Each
  condition has fixed seeds (base + pair), shared by both arms of a pair.
- A failed observation no longer stops a stage: block() records it in
  failures.json and goes on (#739's CLAUDEFABLE-F-001 behavior, without
  resume.py); `follow` treats it as unusable. The stage still writes its
  summary, then exits nonzero if any observation failed (PR #1816 RAS round 2
  C-001), so a driver sees the failure.
- `follow <stage>` replaces follow.py: it reruns, once, every pair with a
  contaminated or unusable observation (contamination: #712's registered rule
  from localize.py, copied verbatim below), and logs each decision in
  follow-decisions.json.
- `smoke` is a short development pair of each condition (QUIC1809_SMOKE_MS
  long, default 10 s), excluded from every statistic and run without the
  quiet-host gate.
- `binaries` checks every binary against its build receipt (SHA-256) and
  records both arms' revisions and policy identities in binaries.json.
Launch under `taskset -c 1-3` (run.HARNESS_CPUS).

Usage: matrix.py <stage>                   (c1-taildrop, c2-random, c3-steady, c4-burst)
       matrix.py binaries
       matrix.py hostfacts LABEL
       matrix.py smoke [attempt]
       matrix.py follow <stage>
       matrix.py rerun <stage> <pair>
       matrix.py order <stage> [pair]
"""
import hashlib
import json
import os
import pathlib
import statistics
import sys
import time
import traceback
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import run  # noqa: E402

ARMS = [('before', 'bbrv3', ''), ('after', 'bbrv3', '')]
WORKLOAD = 'stream'
PAIRS = 5
SEEDS = {'c1-taildrop': 18100, 'c2-random': 18200, 'c3-steady': 18300, 'c4-burst': 18400}
USER_HZ = 100


def host_facts():
    """Read-only record of host settings (verbatim from #735's matrix.py)."""
    cpu = lambda n, f: (pathlib.Path(f'/sys/devices/system/cpu/cpu{n}/{f}').read_text().strip()
                        if pathlib.Path(f'/sys/devices/system/cpu/cpu{n}/{f}').exists() else None)
    out = {}
    for n in [1, 4, 5] + list(range(8, 16)):
        out[n] = dict(driver=cpu(n, 'cpufreq/scaling_driver'), governor=cpu(n, 'cpufreq/scaling_governor'),
                      epp=cpu(n, 'cpufreq/energy_performance_preference'), min=cpu(n, 'cpufreq/scaling_min_freq'),
                      max=cpu(n, 'cpufreq/scaling_max_freq'), boost=cpu(n, 'cpufreq/boost'),
                      idle_states=[cpu(n, f'cpuidle/state{s}/name') for s in range(4)],
                      idle_disabled=[cpu(n, f'cpuidle/state{s}/disable') for s in range(4)])
    sysfs = lambda p: pathlib.Path(p).read_text().strip() if pathlib.Path(p).exists() else None
    return dict(unix_ns=time.time_ns(), cpus=out, kernel=sysfs('/proc/sys/kernel/osrelease'),
                perf_event_paranoid=sysfs('/proc/sys/kernel/perf_event_paranoid'),
                amd_pstate_status=sysfs('/sys/devices/system/cpu/amd_pstate/status'),
                cpuidle_governor=sysfs('/sys/devices/system/cpu/cpuidle/current_governor'),
                timer_migration=sysfs('/proc/sys/kernel/timer_migration'))


# ---- #738's quiet-host gate (verbatim from its matrix.py, 070e1597) ----
QUIET_WINDOW_S = 60      # seconds of quiet needed before a block starts
QUIET_MEAN = 0.05        # foreign cores, mean over the window
QUIET_PEAK = 0.30        # foreign cores, any one-second sample
QUIET_GIVE_UP_S = 6 * 3600


def wait_quiet():
    """Wait until the fixture cores and siblings carry under 0.05 cores mean (0.30 peak) for 60 s."""
    cpus = run.FIXTURE_CPUS + run.SIBLING_CPUS
    started = time.time()
    while True:
        samples = []
        prev = run.proc_stat_cpus()
        for _ in range(QUIET_WINDOW_S):
            time.sleep(1)
            cur = run.proc_stat_cpus()
            samples.append(sum(cur[c]['busy'] - prev[c]['busy'] for c in cpus) / 100)
            prev = cur
        mean, peak = sum(samples) / len(samples), max(samples)
        if mean < QUIET_MEAN and peak < QUIET_PEAK:
            print(f'quiet: mean {mean:.3f} peak {peak:.2f} after {time.time() - started:.0f} s', flush=True)
            return
        print(f'busy: mean {mean:.3f} peak {peak:.2f}; waiting', flush=True)
        if time.time() - started > QUIET_GIVE_UP_S:
            raise SystemExit('host never quiet; stage not continued')


def rotated(arms, block):
    k = (block - 1) % len(arms)
    return arms[k:] + arms[:k]


# ---- #712's registered contamination rule (verbatim from localize.py) ----
FIXTURE_CPUS, SIBLING_CPUS = run.FIXTURE_CPUS, run.SIBLING_CPUS


def contamination(samples, window):
    """Foreign CPU on fixture cores and their SMT siblings during the measured window.

    samples: host-cpu.json rows (1 s); window: [start_ns, end_ns]. Foreign CPU is the busy
    time on those CPUs minus the fixture processes' own CPU time, in cores.
    """
    sel = [s for s in samples if window[0] <= s['unix_ns'] <= window[1]]
    cpus = FIXTURE_CPUS + SIBLING_CPUS
    per, sib = [], []
    for a, b in zip(sel, sel[1:]):
        dt = (b['unix_ns'] - a['unix_ns']) / 1e9
        busy = sum(b['cpus'][str(c)]['busy'] - a['cpus'][str(c)]['busy'] for c in cpus) / USER_HZ
        own = sum((b['fixture_ticks'][r] or a['fixture_ticks'][r]) - a['fixture_ticks'][r]
                  for r in a['fixture_ticks'] if a['fixture_ticks'][r] is not None) / USER_HZ
        per.append(max(0.0, (busy - own) / dt))
        sib.append(sum(b['cpus'][str(c)]['busy'] - a['cpus'][str(c)]['busy'] for c in SIBLING_CPUS) / USER_HZ / dt)
    if not per:
        return dict(contaminated=None, reason='no samples in window')
    mean, peak = statistics.fmean(per), max(per)
    return dict(foreign_mean_cores=mean, foreign_max_cores=peak, sibling_mean_cores=statistics.fmean(sib), samples=len(per),
                contaminated=mean > 0.10 or peak > 0.50)


def record(name, key, value):
    path = run.ART / name
    out = json.loads(path.read_text()) if path.exists() else {}
    out.setdefault(key, []).append(value)
    run.write(path, out)


def observe(phase, variant, controller, pair, path, seed, tag=''):
    try:
        return run.run_case(phase, variant, WORKLOAD, pair, controller, path=path, seed=seed, tag=tag)
    except Exception as e:  # noqa: BLE001 - the attempt is retained; follow decides on a rerun
        name = f'{phase}-{path}-{WORKLOAD}-p{pair}-{variant}-{controller}' + (f'-{tag}' if tag else '')
        print(f'OBSERVATION-FAILED {name}: {e!r}', flush=True)
        record('failures.json', name, dict(unix_ns=time.time_ns(), error=repr(e), traceback=traceback.format_exc(),
                                          root=str(run.OBS)))
        return None


def block(phase, path, pair, quiet=True):
    if quiet:
        wait_quiet()
    seed = SEEDS[path.split('@')[0]] + pair
    return [observe(phase, variant, controller, pair, path, seed, tag) for variant, controller, tag in rotated(ARMS, pair)]


def observation_dirs(root, phase, path, pair):
    return [root / (f'{phase}-{path}-{WORKLOAD}-p{pair}-{v}-{c}' + (f'-{t}' if t else '')) for v, c, t in ARMS]


def judge(d):
    """Usable and uncontaminated? Returns (ok, reason)."""
    try:
        receipt = json.loads((d / 'receipt.json').read_text())
        if receipt['exit_codes'] != [0, 0] or receipt.get('relay_exit') not in (None, 0):
            return False, f'exit codes {receipt["exit_codes"]} relay {receipt.get("relay_exit")}'
        run.summarize(d)
        if not (d / 'send.bbr-trace.json').exists():
            return False, 'no transition trace'
        facts = json.loads((d / 'host-facts.json').read_text())
        c = contamination(json.loads((d / 'host-cpu.json').read_text()), facts['measure_window_unix_ns'])
    except Exception as e:  # noqa: BLE001
        return False, f'unusable: {e!r}'
    if c['contaminated'] is not False:
        return False, f'contaminated: {c}'
    return True, 'clean'


def follow(stage):
    for pair in range(1, PAIRS + 1):
        verdicts = {d.name: judge(d) for d in observation_dirs(run.OBS, 'main', stage, pair)}
        bad = {k: v[1] for k, v in verdicts.items() if not v[0]}
        rerun_root = run.ART / 'observations-rerun'
        done = any(d.exists() for d in observation_dirs(rerun_root, 'main', stage, pair))
        record('follow-decisions.json', stage, dict(pair=pair, bad=bad, rerun=bool(bad) and not done, already=done))
        if bad and not done:
            run.OBS = rerun_root
            block('main', stage, pair)
            run.OBS = run.ART / 'observations'


def main(argv):
    stage = argv[1]
    run.ART.mkdir(parents=True, exist_ok=True)
    if stage == 'hostfacts':
        (run.ART / 'hostfacts').mkdir(exist_ok=True)
        out = run.ART / 'hostfacts' / f'{argv[2]}.json'
        assert not out.exists(), out
        run.write(out, host_facts())
        return
    if stage == 'binaries':
        out = {}
        for name in ['before', 'after', 'relay']:
            receipt = json.loads((run.ART / 'bin' / f'{name}-build.json').read_text())
            for key, b in receipt['builds'].items():
                got = hashlib.sha256((run.ART / b['binary']).read_bytes()).hexdigest()
                assert got == b['sha256'], (name, key, got)
            out[name] = dict(revision=receipt['revision'], identity=receipt.get('identity'),
                             sha256={k: b['sha256'] for k, b in receipt['builds'].items()})
        out['checked_unix_ns'] = time.time_ns()
        path = run.ART / 'binaries.json'
        assert not path.exists(), path
        run.write(path, out)
        print(json.dumps(out, indent=1))
        return
    run.ensure_credentials()
    if stage == 'smoke':
        # Harness check only; excluded from every statistic.
        attempt = argv[2] if len(argv) > 2 else ''
        ms = int(os.environ.get('QUIC1809_SMOKE_MS', '10000'))
        rows = []
        for path in run.CONDITIONS:
            rows += block('smoke' + attempt, f'{path}@{ms}', 1, quiet=False)
    elif stage == 'follow':
        follow(argv[2])
        return
    elif stage == 'rerun':
        # One same-seed rerun of a contaminated or unusable block, under a separate root.
        name, pair = argv[2], int(argv[3])
        run.OBS = run.ART / 'observations-rerun'
        rows = block('main', name, pair)
        stage = f'rerun-{name}-p{pair}'
    elif stage == 'order':
        # The even pairs in the registered after-first order, same seeds, under a separate root.
        name = argv[2]
        pairs = range(2, PAIRS + 1, 2)
        run.OBS = run.ART / 'observations-order'
        stage = f'order-{name}'
        if len(argv) > 3:
            pairs = [int(argv[3])]
            assert pairs[0] % 2 == 0, pairs
            run.OBS = run.ART / 'observations-order-rerun'
            stage = f'order-rerun-{name}-p{pairs[0]}'
        rows = []
        for pair in pairs:
            rows += block('main', name, pair)
    else:
        assert stage in run.CONDITIONS, stage
        rows = []
        for pair in range(1, PAIRS + 1):
            rows += block('main', stage, pair)
    run.write(run.ART / f'{stage}-summary.json', [dict(id=r['id'], goodput_mbps=r['goodput_mbps']) for r in rows if r])
    failed = sum(1 for r in rows if r is None)
    if failed:
        raise SystemExit(f'{stage}: {failed} observation(s) failed; see failures.json')


if __name__ == '__main__':
    main(sys.argv)
