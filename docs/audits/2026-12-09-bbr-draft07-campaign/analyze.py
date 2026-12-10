#!/usr/bin/env python3
"""#1809 analysis: per-pair metrics and medians for the four conditions; no pass/fail gate.

New for this record. Reads each observation's fixture records (run.summarize),
the relay report (forward FIFO wait and delivered bytes per 10 ms) and the
sender's transition trace (send.bbr-trace.json), and writes summary.json:

- startup_exit_ms and startup_exit_cause: the first Startup exit, in ms from
  the bulk start (model time zero), and its cause (loss, plateau, ecn, none);
  startup_exits counts every exit (undo and ProbeRTT can return to Startup);
  startup_loss_rounds lists each Startup loss-round close (the exit test's
  count, lost packets, loss bytes, loss flight, recovery eligibility).
- startup_peak_wait_ms: the peak forward FIFO wait, a proxy for queue-induced
  RTT inflation (the reverse FIFO also carries the fixture's 32-byte control
  replies, which it does not measure), over the relay's nominal 10 ms buckets
  that end before the first Startup exit; startup_drain_peak_wait_ms extends the window
  to Drain's end, where the Startup queue usually peaks.
- probe_rtt_entries, probe_rtt_per_minute, probe_rtt_intervals_s (between
  entries) and probe_rtt_pauses_ms (entry to exit): entries inside the
  measured window [0, measure_ms) only; a pause that ends after the window
  keeps its observed exit, and one with no exit is None (unfinished).
- goodput_mbps over the whole measured window (warmup is 0, so it includes
  Startup) and goodput_after_10s_mbps from the receiver's per-second bytes.
- time_to_90pct_ms: the end of the first window of ten relay buckets whose
  forward delivered IP bytes, over the window's elapsed time from the previous
  bucket's timestamp, reach 90% of the 100 Mbit/s link rate (reported for every
  condition; the plan asks for it on c4). The buckets are timestamped when the
  sampler runs, so a window can be longer than 100 ms.

A pair uses its rerun (observations-rerun) when matrix.judge rejects either
main observation and the rerun's are both usable; the substitution is
recorded. An even pair uses its registered-order run (observations-order)
when both of its observations are usable, or else its order rerun
(observations-order-rerun) when both of those are, recorded in order_substitutions;
QUIC1809_BEFORE_FIRST=1 ignores them and writes summary-before-first.json.
A pair enters the statistics only if both observations of its selected
attempt pass matrix.judge; otherwise it is listed in `unusable` with each
rejection reason (PR #1816 RAS round 2 C-003), and a condition with fewer
than five accepted pairs is marked incomplete. Medians are per arm and of the per-pair after - before difference.

Usage: analyze.py [phase]   (default main; `smoke` for the development pairs)
"""
import json
import os
import statistics
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import matrix  # noqa: E402
import run  # noqa: E402

LINK_BPS = 100e6
WINDOW_SAMPLES = 10  # 10 x 10 ms relay samples
METRICS = ['startup_exit_ms', 'startup_peak_wait_ms', 'startup_drain_peak_wait_ms', 'probe_rtt_per_minute',
           'probe_rtt_pause_median_ms', 'goodput_mbps', 'goodput_after_10s_mbps', 'time_to_90pct_ms']


def trace_metrics(d, cfg):
    t = json.loads((d / 'send.bbr-trace.json').read_text())
    phases, causes, zero = t['phases'], t['causes'], cfg['start_unix_ns']
    ms = lambda r: (r[1] - zero) / 1e6
    out = dict(trace_overflow=t['overflow'], trace_foreign=t['foreign_events'], identity_arm=t['arm'])
    exits = [r for r in t['rows'] if r[0] in (1, 2) and phases[r[3]] == 'startup' and phases[r[4]] != 'startup']
    out['startup_exits'] = [dict(ms=ms(r), to=phases[r[4]], cause=causes[r[5]]) for r in exits]
    out['startup_exit_ms'] = ms(exits[0]) if exits else None
    out['startup_exit_cause'] = causes[exits[0][5]] if exits else 'no exit'
    out['startup_loss_rounds'] = [dict(ms=ms(r), count=r[10], packets=r[11], loss_bytes=r[12], loss_flight=r[13],
                                       recovery_eligible=bool(r[14]), overflow=bool(r[15])) for r in t['rows'] if r[0] == 3]
    drain_end = next((ms(r) for r in t['rows'] if r[0] in (1, 2) and phases[r[3]] == 'drain' and exits and r[1] >= exits[0][1]), None)
    out['drain_end_ms'] = drain_end
    enters = [r for r in t['rows'] if r[0] == 4 and 0 <= ms(r) < cfg['measure_ms']]
    leaves = [r for r in t['rows'] if r[0] == 5]
    out['probe_rtt_entries_ms'] = [ms(r) for r in enters]
    out['probe_rtt_entries'] = len(enters)
    out['probe_rtt_per_minute'] = len(enters) / (cfg['measure_ms'] / 60000)
    out['probe_rtt_intervals_s'] = [(b[1] - a[1]) / 1e9 for a, b in zip(enters, enters[1:])]
    pauses = []
    for e in enters:
        x = next((r for r in leaves if r[1] >= e[1]), None)
        pauses.append((x[1] - e[1]) / 1e6 if x else None)
    out['probe_rtt_pauses_ms'] = pauses
    done = [p for p in pauses if p is not None]
    out['probe_rtt_pause_median_ms'] = statistics.median(done) if done else None
    out['phase_changes'] = sum(1 for r in t['rows'] if r[0] in (1, 2))
    return out


def relay_metrics(d, startup_exit_ms, drain_end_ms):
    relay = json.loads((d / 'relay.json').read_text())
    series = relay['ForwardWait']  # [ms, max wait ns, delivered IP bytes]
    peak = lambda end: max((s[1] for s in series if 0 <= s[0] <= end), default=0) / 1e6 if end is not None else None
    target = 0.9 * LINK_BPS / 8 * WINDOW_SAMPLES * 0.01
    t90 = None
    for i in range(1, len(series) - WINDOW_SAMPLES + 1):
        w = series[i:i + WINDOW_SAMPLES]
        elapsed_ms = w[-1][0] - series[i - 1][0]
        if series[i - 1][0] >= 0 and sum(s[2] for s in w) >= target * elapsed_ms / (WINDOW_SAMPLES * 10):
            t90 = w[-1][0]
            break
    fwd = relay['Forward']['Stats']
    return dict(startup_peak_wait_ms=peak(startup_exit_ms), startup_drain_peak_wait_ms=peak(drain_end_ms),
                peak_wait_ms=relay['PeakForwardWaitNS'] / 1e6, peak_wait_at_ms=relay['PeakForwardWaitAtMS'], time_to_90pct_ms=t90,
                capacity_bytes=relay['CapacityBytes'], deterministic_drops=relay['DeterministicDrops'],
                deterministic_drop_ms=relay['DeterministicDropMS'], forward_before_zero=relay['ForwardBeforeZero'],
                overflow=fwd['Overflow'], random_drop=fwd['RandomDrop'], forward_received=fwd['Received'])


def observation(d):
    cfg = json.loads((d / 'config.json').read_text())
    row = run.summarize(d)
    tm = trace_metrics(d, cfg)
    out = dict(id=row['id'], variant=row['variant'], pair=row['pair'], seed=row['seed'], goodput_mbps=row['goodput_mbps'],
               goodput_after_10s_mbps=statistics.fmean(row['per_second_mbps'][10:]) if len(row['per_second_mbps']) > 10 else None,
               source=row['source'], **tm)
    out.update(relay_metrics(d, tm['startup_exit_ms'], tm['drain_end_ms']))
    facts = json.loads((d / 'host-facts.json').read_text())
    try:
        out['contamination'] = matrix.contamination(json.loads((d / 'host-cpu.json').read_text()), facts['measure_window_unix_ns'])
    except KeyError as e:  # a development host without minimax's CPU numbering (the 16-CPU Docker VM)
        out['contamination'] = dict(contaminated=None, reason=f'cpu {e} absent')
    receipt = json.loads((d / 'receipt.json').read_text())
    out['started_unix_ns'] = receipt['start_unix_ns']
    return out


def stats(values):
    values = [v for v in values if v is not None]
    return dict(median=statistics.median(values), minimum=min(values), maximum=max(values), n=len(values)) if values else None


def pair_dirs(root, phase, path, pair):
    return {d.name.rsplit('-bbrv3', 1)[0].rsplit('-', 1)[1]: d for d in matrix.observation_dirs(root, phase, path, pair)}


def main(argv):
    phase = argv[1] if len(argv) > 1 else 'main'
    before_first = os.environ.get('QUIC1809_BEFORE_FIRST') == '1'
    summary = dict(phase=phase, conditions={}, substitutions=[], order_substitutions=[], unusable=[])
    paths = sorted({json.loads(m.read_text())['path'] for m in run.OBS.glob(f'{phase}-*/meta.json')})
    for path in paths:
        cond = path.split('@')[0]
        pairs = []
        for pair in range(1, matrix.PAIRS + 1):
            main_dirs = pair_dirs(run.OBS, phase, path, pair)
            if not any(d.exists() for d in main_dirs.values()):
                continue
            dirs, source = main_dirs, 'observations'
            verdicts = {a: matrix.judge(d) for a, d in main_dirs.items()}
            if not all(v[0] for v in verdicts.values()):
                rerun = pair_dirs(run.ART / 'observations-rerun', phase, path, pair)
                rv = {a: matrix.judge(d) for a, d in rerun.items()}
                if all(d.exists() for d in rerun.values()) and all(v[0] for v in rv.values()):
                    dirs, source = rerun, 'observations-rerun'
                    summary['substitutions'].append(dict(path=path, pair=pair, main=verdicts))
            if pair % 2 == 0 and not before_first:
                for root in ('observations-order', 'observations-order-rerun'):
                    ordered = pair_dirs(run.ART / root, phase, path, pair)
                    if all(d.exists() for d in ordered.values()) and all(matrix.judge(d)[0] for d in ordered.values()):
                        summary['order_substitutions'].append(dict(path=path, pair=pair, replaced=source, root=root))
                        dirs, source = ordered, root
                        break
            final = {a: matrix.judge(d) for a, d in dirs.items()} if phase == 'main' else {}
            if not all(v[0] for v in final.values()):
                summary['unusable'].append(dict(path=path, pair=pair, source=source,
                                                rejected={a: v[1] for a, v in final.items() if not v[0]}))
                continue
            ok = {}
            for arm, d in dirs.items():
                try:
                    ok[arm] = observation(d)
                except Exception as e:  # noqa: BLE001
                    summary['unusable'].append(dict(id=d.name, error=repr(e)))
            if set(ok) != {'before', 'after'}:
                continue
            order = sorted(ok, key=lambda a: ok[a]['started_unix_ns'])
            diff = {m: (ok['after'][m] - ok['before'][m]) if ok['after'].get(m) is not None and ok['before'].get(m) is not None else None
                    for m in METRICS}
            pairs.append(dict(pair=pair, seed=ok['before']['seed'], order=order, source=source,
                              contaminated=[a for a in ok if ok[a]['contamination'].get('contaminated')], before=ok['before'],
                              after=ok['after'], after_minus_before=diff))
        summary['conditions'][path] = dict(
            scenario=run.CONDITIONS[cond], timing=run.PATHS.get(path) or path, pairs=pairs,
            medians={arm: {m: stats([p[arm][m] for p in pairs]) for m in METRICS} for arm in ['before', 'after']},
            median_after_minus_before={m: stats([p['after_minus_before'][m] for p in pairs]) for m in METRICS},
            startup_exit_causes={arm: [p[arm]['startup_exit_cause'] for p in pairs] for arm in ['before', 'after']},
            complete=len(pairs) == matrix.PAIRS)
    out = run.ART / (('summary-before-first.json' if before_first else 'summary.json') if phase == 'main' else f'summary-{phase}.json')
    run.write(out, summary)
    for path, c in summary['conditions'].items():
        for p in c['pairs']:
            for arm in p['order']:
                o = p[arm]
                print(f"{path} p{p['pair']} {arm:6} exit {o['startup_exit_cause']:8} @ {o['startup_exit_ms'] or 0:7.0f} ms  "
                      f"startup wait {o['startup_peak_wait_ms'] or 0:6.1f} ms (to drain end {o['startup_drain_peak_wait_ms'] or 0:6.1f})  "
                      f"ProbeRTT {o['probe_rtt_entries']} at {[round(x / 1000, 1) for x in o['probe_rtt_entries_ms']]} s "
                      f"pauses {[round(x) if x else x for x in o['probe_rtt_pauses_ms']]} ms  goodput {o['goodput_mbps']:.1f}  "
                      f"t90 {o['time_to_90pct_ms']} ms  contaminated {o['contamination'].get('contaminated')}")
    print('wrote', out)


if __name__ == '__main__':
    main(sys.argv)
