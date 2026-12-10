#!/usr/bin/env python3
"""Finite #1809 builds: the before and after BBRv3 arms with the transition trace, and the relay.

Adapted from #808's readiness build.py (d94b3ec2's record, itself slice 6's)
and #808's L6 build.py (the trace overlay's export). Never edits a tracked
transport source file: every arm is a `git archive` export of a pinned SHA,
and the trace hooks reach the compiler only through `go build -overlay`.
Recorded changes:
- Two arms, both BBRv3 at run time: `before` (a32d6e03b, draft-06 counting)
  and `after` (PR #1813's head; QUIC1809_AFTER overrides the default, because
  review may move it). Both arms carry the trace overlay, so the
  measurement-only cost is the same in each; there are no plain builds.
- Module path port: the frozen campaign module still requires and replaces
  github.com/quic-go/quic-go; the root module is now
  github.com/GridCastIO/quicquic-go. export() rewrites the campaign go.mod's
  require and replace lines and the fixture's imports (fixture/*.go), and
  asserts that no quic-go/quic-go path remains in the module.
- The trace overlay (trace/) is #792's narrowed for #1809 (bbr_trace.go's
  header): a common recorder plus one accessor file per arm, applied with
  `go build -overlay` (TRACE_SITES, each asserted to occur once) instead of
  editing the exported tree.
- Each arm's build receipt records the qlog policy identity in its exported
  bbr_diagnostics.go and asserts the expected one.
- The relay is the readiness relay with #1809's three additions
  (relay/main.go header) plus model-overlay/wait.go, built from the same frozen
  tree as before (e4f322cb), with the Linux ECN patch. `relay-v3` (unpatched)
  and `calibrate` are not built: this campaign has no relay calibration stage.
- QUIC1809_ART (relative to the worktree root) and QUIC1809_GOARCH override
  the artifact directory and the Linux architecture, for development builds
  (linux/arm64 under Docker on the Mac); the campaign uses the defaults.
- No EXPECTED or REGISTERED hashes: every binary is new to this record.

Usage: build.py [before|after|relay ...]   (default: all three)
"""
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[3]
HERE = Path(__file__).resolve().parent
ART = ROOT / os.environ.get('QUIC1809_ART', '.local/bbr-1809-campaign')
CAMPAIGN = 'docs/audits/2026-09-25-bbrv3-q1-campaign'
HEAP_PATCH = ('798f499878290fc70a0df9db1c067c326ec3b3af', 'docs/audits/2026-09-30-bbr-causal-diagnosis/fixture-heap-diagnostics.patch')
FROZEN = 'e4f322cbbfd4225a4b714e08ec19c958cccadcb0'  # the readiness relay's frozen model tree
REVISIONS = {
    'before': 'a32d6e03b75f5d9f83cfe9fd68a0a7825a5c5af2',  # main before #1809: draft-06 counting and 5 s ProbeRTT schedule
    'after': os.environ.get('QUIC1809_AFTER', 'ac2deb613b62db5950684e0f98634a773ef5e029'),  # PR #1813's head
}
IDENTITY = {'before': 'bbrv3-draft06-classic-ecn-v1', 'after': 'bbrv3-draft07-classic-ecn-v1'}
OLD_MODULE, NEW_MODULE = 'github.com/quic-go/quic-go', 'github.com/GridCastIO/quicquic-go'
LINUX = {'GOOS': 'linux', 'GOARCH': os.environ.get('QUIC1809_GOARCH', 'amd64')}
ENV = {**os.environ, 'GOTOOLCHAIN': 'go1.27.0', 'GOFLAGS': '-mod=mod', 'CGO_ENABLED': '0', 'GOWORK': 'off'}

# The trace hooks: (tree path, exact text, replacement). Each text occurs once in each arm.
TRACE_SITES = [
    # Bracket every feedback event; the deferred end runs after Feedback's own deferred recovery and CE steps.
    ('internal/congestion/bbr_sender.go', 'func (b *BBRSender) Feedback(e FeedbackEvent) {\n',
     'func (b *BBRSender) Feedback(e FeedbackEvent) {\n\ttraceFeedbackStart(b, e.Time)\n\tdefer traceFeedbackEnd(b, e.Time)\n'),
    # Startup's loss-exit inputs at each loss-round close that had loss (#792's loss-round site).
    ('internal/congestion/bbr_sender.go', '\tif lossRoundStart {\n\t\tif b.lossPending && b.phase == bbrStartup',
     '\tif lossRoundStart {\n\t\ttraceStartupLossRound(b, e.Time)\n\t\tif b.lossPending && b.phase == bbrStartup'),
    ('internal/congestion/bbr_sender.go', '\t\t\tb.noteLossExit()\n\t\t\tb.phase = bbrDrain\n',
     '\t\t\ttraceCause(b, traceCauseLoss)\n\t\t\tb.noteLossExit()\n\t\t\tb.phase = bbrDrain\n'),
    ('internal/congestion/bbr_sender.go', '\t\tif b.plateau >= 3 && b.phase == bbrStartup {\n',
     '\t\tif b.plateau >= 3 && b.phase == bbrStartup {\n\t\t\ttraceCause(b, traceCausePlateau)\n'),
    ('internal/congestion/bbr_ecn.go', '\t\tif b.phase == bbrStartup {\n\t\t\tb.phase = bbrDrain\n',
     '\t\tif b.phase == bbrStartup {\n\t\t\ttraceCause(b, traceCauseECN)\n\t\t\tb.phase = bbrDrain\n'),
    ('internal/congestion/bbr_recovery.go', '\t\t\tcase b.undo.phase == bbrStartup && b.phase != bbrStartup:\n',
     '\t\t\tcase b.undo.phase == bbrStartup && b.phase != bbrStartup:\n\t\t\t\ttraceCause(b, traceCauseUndo)\n'),
    # ProbeRTT entry, after the entry block's assignments; exit, once its gate has passed.
    ('internal/congestion/bbr_probe_rtt.go', '\t\tb.probeRTTHoldUntil, b.probeRTTRoundDone = 0, false\n\t}\n\tif e.Delivery.Delivered > b.delivered {\n',
     '\t\tb.probeRTTHoldUntil, b.probeRTTRoundDone = 0, false\n\t\ttraceProbeRTTEnter(b, e.Time)\n\t}\n\tif e.Delivery.Delivered > b.delivered {\n'),
    ('internal/congestion/bbr_probe_rtt.go', 'now <= b.probeRTTHoldUntil {\n\t\treturn\n\t}\n',
     'now <= b.probeRTTHoldUntil {\n\t\treturn\n\t}\n\ttraceProbeRTTExit(b, now)\n'),
    # The fixture writes the trace once it has written its own record (#792's site).
    ('campaign/fixture/main.go', "\tif err = os.WriteFile(*output, append(data, '\\n'), 0600); err != nil {\n\t\treturn err\n\t}\n",
     "\tif err = os.WriteFile(*output, append(data, '\\n'), 0600); err != nil {\n\t\treturn err\n\t}\n\tbbrTraceDumpAtExit()\n"),
]
# New overlay files: (record path, tree path); the arm file is chosen per arm.
TRACE_FILES = [('trace/bbr_trace.go', 'internal/congestion/bbr_trace.go'), ('trace/quic_trace_exit.go', 'bbr_trace_exit.go'),
               ('trace/fixture_trace_exit.go', 'campaign/fixture/bbr_trace_exit.go')]
TRACE_ARM = {'before': 'trace/bbr_trace_before.go', 'after': 'trace/bbr_trace_after.go'}


def git(*args, **kw):
    return subprocess.check_output(['git', *args], cwd=ROOT, **kw)


def replace(path, old, new):
    s = path.read_text()
    assert s.count(old) == 1, (path, old)
    path.write_text(s.replace(old, new))


def export(name, rev, port):
    full_rev = git('rev-parse', rev, text=True).strip()
    tree = ART / 'src' / name
    assert not tree.exists(), f'{tree} exists; builds never overwrite a prior tree'
    tree.mkdir(parents=True)
    subprocess.run(['tar', '-x', '-C', str(tree)], input=git('archive', '--format=tar', full_rev), check=True)
    module = tree / 'campaign'
    module.mkdir()
    for f in ['go.mod', 'go.sum']:
        shutil.copy(tree / CAMPAIGN / f, module / f)
    for d in ['fixture', 'model']:
        shutil.copytree(tree / CAMPAIGN / d, module / d)
    replace(module / 'go.mod', f'replace {OLD_MODULE} => ../../..', f'replace {OLD_MODULE} => ..')
    if port:
        # #1809 module path port: the root module is github.com/GridCastIO/quicquic-go.
        replace(module / 'go.mod', f'\t{OLD_MODULE} v0.0.0\n', f'\t{NEW_MODULE} v0.0.0\n')
        replace(module / 'go.mod', f'replace {OLD_MODULE} => ..', f'replace {NEW_MODULE} => ..')
        for f in (module / 'fixture').glob('*.go'):
            f.write_text(f.read_text().replace(f'"{OLD_MODULE}', f'"{NEW_MODULE}'))
        left = [str(f) for f in module.rglob('*') if f.is_file() and OLD_MODULE in f.read_text(errors='replace')]
        assert not left, left
        assert git('show', f'{full_rev}:go.mod', text=True).splitlines()[0] == f'module {NEW_MODULE}'
    (module / 'heap.patch').write_bytes(git('show', ':'.join(HEAP_PATCH)))
    subprocess.run(['patch', '-p1', '--forward', '--batch', '-i', 'heap.patch'], cwd=module, check=True)
    shutil.copy(HERE / 'model-overlay/next.go', module / 'model/next.go')
    shutil.copy(HERE / 'model-overlay/wait.go', module / 'model/wait.go')
    return full_rev, tree, module


def trace_overlay(name, tree):
    """Write the patched hook files and the new files outside the tree; return the -overlay JSON path."""
    out = ART / 'overlay' / name
    assert not out.exists(), out
    replace_map = {}
    for rel, old, new in TRACE_SITES:
        dst = out / rel
        if rel not in replace_map:
            dst.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy(tree / rel, dst)
            replace_map[rel] = str(dst)
        replace(dst, old, new)
    # Not bbr_trace_arm.go: an _arm.go suffix is a GOARCH build constraint.
    for src, rel in TRACE_FILES + [(TRACE_ARM[name], 'internal/congestion/bbr_trace_variant.go')]:
        assert not (tree / rel).exists(), rel
        dst = out / rel
        dst.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy(HERE / src, dst)
        replace_map[rel] = str(dst)
    subprocess.run(['gofmt', '-l', '-w', str(out)], check=True)
    spec = out / 'overlay.json'
    spec.write_text(json.dumps({'Replace': {str(tree / rel): dst for rel, dst in replace_map.items()}}, indent=2) + '\n')
    return spec, sorted(replace_map)


def go_build(module, pkg, binary, label, platform=LINUX, overlay=None):
    assert not binary.exists(), f'{binary} exists; builds never overwrite'
    # -buildvcs=false: binaries must not depend on the enclosing worktree's HEAD.
    cmd = ['go', 'build', '-trimpath', '-buildvcs=false', *(['-overlay', str(overlay)] if overlay else []),
           '-ldflags', '-X main.sourceRevision=' + label, '-o', str(binary), pkg]
    subprocess.run(cmd, cwd=module, env={**ENV, **platform}, check=True)
    modules = subprocess.check_output(['go', 'version', '-m', str(binary)], env=ENV, text=True).splitlines()
    return dict(binary=str(binary.relative_to(ART)), sha256=hashlib.sha256(binary.read_bytes()).hexdigest(), command=cmd,
                platform=f"{platform['GOOS']}/{platform['GOARCH']}",
                modules=[line.split('\t')[1:4] for line in modules if line.startswith('\tdep\t') or line.startswith('\t=>\t')])


def build(name):
    (ART / 'bin').mkdir(parents=True, exist_ok=True)
    if name == 'relay':
        # The relay model is the frozen Q1 model; build from the frozen tree (its module is still quic-go's).
        full_rev, tree, module = export('relay', FROZEN, port=False)
        (module / 'relay').mkdir()
        shutil.copy(HERE / 'relay/main.go', module / 'relay/main.go')
        subprocess.run(['patch', '-p1', '--forward', '--batch', '-i', str(HERE / 'relay/linux-ecn.patch')], cwd=module, check=True)
        (module / 'launch').mkdir()
        shutil.copy(HERE / 'launch/main.go', module / 'launch/main.go')
        out = {'relay-linux': go_build(module, './relay', ART / 'bin' / 'relay-linux', full_rev),
               'launch': go_build(module, './launch', ART / 'bin' / 'launch', full_rev)}
        receipt = dict(variant='relay', revision=full_rev, overlays=['model-overlay/next.go', 'model-overlay/wait.go'], builds=out)
    else:
        full_rev, tree, module = export(name, REVISIONS[name], port=True)
        diag = (tree / 'bbr_diagnostics.go').read_text()
        identity = re.search(r'policy=(\S+)', diag).group(1)
        assert identity == IDENTITY[name], (name, identity)
        spec, files = trace_overlay(name, tree)
        overlays = [src for src, _ in TRACE_FILES] + [TRACE_ARM[name]]
        label = f'{full_rev}+trace1809'
        receipt = dict(variant=name, revision=full_rev, identity=identity, heap_fixture=':'.join(HEAP_PATCH),
                       module_port=[OLD_MODULE, NEW_MODULE], overlay_json=str(spec.relative_to(ART)), overlay_tree_files=files,
                       overlay_sha256={rel: hashlib.sha256((HERE / rel).read_bytes()).hexdigest() for rel in overlays},
                       builds={'fixture': go_build(module, './fixture', ART / 'bin' / f'{name}-fixture', label, overlay=spec)})
    receipt['go'] = subprocess.check_output(['go', 'version'], cwd=ART, env=ENV, text=True).strip()
    receipt['host'] = os.uname().nodename
    (ART / 'bin' / f'{name}-build.json').write_text(json.dumps(receipt, indent=2) + '\n')
    print(name, 'built', {k: b['sha256'][:16] for k, b in receipt['builds'].items()})


if __name__ == '__main__':
    for v in sys.argv[1:] or ['before', 'after', 'relay']:
        assert v in ('before', 'after', 'relay'), v
        build(v)
