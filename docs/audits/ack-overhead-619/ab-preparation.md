# A/B preparation and route authorization for issue #619

Venue C is still running; no A/B application attempt has started. The four planned arms remain Reno/ordinary, Reno/local-16, BBRv3/ordinary and BBRv3/local-16, with matched endpoint settings. Application, wiremux and quicquic-go pins remain those in the corrected execution registration.

A/B preparation is conservatively charged from 2026-12-05 06:32 UTC, including the source preparation that overlaps C. The original six-hour A/B ceiling therefore ends at 12:32 UTC (07:32 America/New_York); it is not reset when A starts. The at-most-48 charged A/B attempts, at-most-108 whole-campaign attempts and original whole-campaign twelve-hour ceiling remain unchanged.

The existing physical fixture's allocation owner obtained router address `192.0.2.103` from DHCP server `192.0.2.1`, using its fixed router MAC. Its native allocation record is `run-20261205T072532.538803000Z`; the eight-hour lease expires conservatively at 15:25 UTC, beyond the A/B ceiling. Both allocation custody flags are false after exact cleanup. No spare address was guessed from neighbor-cache absence. Current interface identities and 1500-byte MTUs match the registered Linux/Mac physical path, and the retained historical router and Reno competitor executables match their accepted SHA-256 values.

The owner ran the prepared native-authentication wizard on mac-receiver. Native policy readback verifies only four new exact NOPASSWD commands: additions/deletions for `10.204.1.2` and `10.204.1.3` through `192.0.2.103`, scoped to `en8`, with locked MTU 1500 on additions. Policy SHA-256 is `2003888910dd7ff08468544f570276f0e7b282ba61b7e75e686819b78bc8a5c0`, and native NOTAFTER is the original A/B deadline, 12:32 UTC. The unrelated root-Python negative check is denied. No physical trial route has been created yet. The temporary file will be reconciled only after exact fixture cleanup.

The existing fixture only admits the historical two deployment policies and clears child environments. The archived measurement adapter below adds an issue-specific, closed `ack619` entry to admit the planned Reno/conservative arm and pass only the trace directory, approved process-only probe bit and GOMAXPROCS=4 to the unprivileged GridCast children. It requires matching controller, ACK flags and probe bit at both peers. It changes neither privilege/custody ownership nor router, competitor, path, service queue, timing or cleanup semantics. Unmarked historical inputs retain their old policy grammar. This is private campaign source, not a maintained framework or deployment. The 36 existing physical tests, eight topology tests, seven controller tests and four focused adapter checks pass.

The old competitor certificate expired November 2. Fresh ECDSA P-256 test credentials retain the `q1-campaign` subject/SAN and are pinned identically at both peers. Certificate SHA-256 is `5d2f0c3d65609be171bc0b761ae06db13132e0848df5538169e3d3ceca1676ec`. Only hashes and provenance are published; private key bytes and invitations remain in private custody. The original 2 GiB dataset was rehashed on Linux and matches `f7e1e6df828ac172ecdfa61bb80c36ebcfd729ba9022bb6a194b37421e09b0b8`.

Venue A is prepared as a native Thunderbolt transfer from mac-sender to mac-receiver, MTU 1500, with a fixed 16 GiB source and five interleaved repetitions per arm. The actual source digest, physical-host checks and runnable commands will be recorded after staging and before its first application attempt. Each successful arm must retain at least 30 seconds of transport delivery; a shorter run will be retained as insufficient duration, not silently accepted. No fast-link traffic starts before C finishes. The local native process custodian's cancellation check joined its child. Existing scoped powermetrics permission on mac-receiver supports a driver-stopped host capture; the longer native check yielded nine complete records. Per-core idle/down residency, classified E/P, is used for activity: a cluster being awake is not the same as all its cores being busy. mac-sender lacks this scoped sampler grant, which remains an explicit observation limit.

The 20 B manifests retain the registered 100 Mbit/s shared bottleneck, 100 ms RTT, fixed 1,251,220-IP-byte drop-tail service queues, backlogged Reno competitor, 60-second competitor warmup/measurement windows and 2 GiB focal transfer. Seed is held across the four arms within each repetition. They reuse the existing native owner for process joins, exact route/namespace custody, canonical packet/timing counters, exports and host admission. New app/dependency pins, diagnostics, GOMAXPROCS=4 and fresh test credentials remain differences from the historical CPU observation on GridCast issue #1719; the new comparison isolates policies on the current workload and will not by itself prove the exact historical cause.

Anonymized publication copy of the private measurement adapter diff (example path bindings differ from the executed source; restore the private canonical archive in [publication provenance](publication-provenance.json) for exact reproduction):

```diff
diff --git i/scripts/wiremux-impairment/mac_process.py w/scripts/wiremux-impairment/mac_process.py
index 12a2cd9..733760d 100644
--- i/scripts/wiremux-impairment/mac_process.py
+++ w/scripts/wiremux-impairment/mac_process.py
@@ -12,7 +12,7 @@ import socket
 import subprocess
 import time
 
-from physical import MAC_IP, validate, receiver_command, validate_manifest, validate_competitor_config
+from physical import ack619_environment, MAC_IP, validate, receiver_command, validate_manifest, validate_competitor_config
 from mac_child import Child
 
 
@@ -114,7 +114,7 @@ def serve(root, manifest, seconds=600):
                             validate_competitor_config(cfg)
                             if argv[4] not in {item['path'] for item in entry.get('inputs',[])}:raise ValueError('competitor configuration is unpinned')
                         stdout=(root/(role+'-stdout.txt')).open('xb');stderr=(root/(role+'-stderr.txt')).open('xb');streams.extend([stdout,stderr])
-                        child=Child(argv,stdout=stdout,stderr=stderr,env={'HOME':str(pathlib.Path.home()),'PATH':'/usr/bin:/bin','LANG':'C'})
+                        child=Child(argv,stdout=stdout,stderr=stderr,env={**{'HOME':str(pathlib.Path.home()),'PATH':'/usr/bin:/bin','LANG':'C'},**(ack619_environment(entry) if role=='gridcast' else {})})
                         children[role]=child;receipts[role]=dict(pid=child.pid,start_monotonic=time.monotonic(),sha256=entry['sha256'])
                         reply=dict(role=role,pid=child.pid)
                     conn.sendall(json.dumps(reply).encode())
diff --git i/scripts/wiremux-impairment/physical.py w/scripts/wiremux-impairment/physical.py
index ec647a0..ab28b9b 100644
--- i/scripts/wiremux-impairment/physical.py
+++ w/scripts/wiremux-impairment/physical.py
@@ -188,6 +188,18 @@ class PhysicalTopology(Topology):
         return snapshot
 
 
+# Frozen issue #619 measurement adapter, not intended for maintained rollout.
+def ack619_environment(entry):
+    value=entry.get('ack619')
+    if value is None:return {}
+    if not isinstance(value,dict) or set(value)!={'trace_dir','probe'} or type(value['probe']) is not bool or not isinstance(value['trace_dir'],str):raise ValueError('invalid issue #619 measurement settings')
+    trace=pathlib.PurePosixPath(value['trace_dir'])
+    roots=('/home/OPERATOR/ack619-ab-20261205','/Users/OPERATOR/ack619-ab-20261205')
+    if not trace.is_absolute() or '..' in trace.parts or not any(str(trace).startswith(root+'/attempts/') for root in roots) or trace.name!='trace':raise ValueError('invalid issue #619 trace directory')
+    if value['probe'] and '--quic-controller=bbrv3' not in entry['argv']:raise ValueError('issue #619 probe requires BBRv3')
+    return {'ACK619_TRACE_DIR':str(trace),'GRIDCAST_ACK16_PROBE':'1' if value['probe'] else '0','GOMAXPROCS':'4'}
+
+
 def admitted_command(role, entry, spec):
     """Closed role grammar followed by exact argv/hash admission at execution."""
     validate(spec)
@@ -203,17 +215,18 @@ def admitted_command(role, entry, spec):
         if len(argv) != 15 or argv[1::2] != ['-role','-config','-local','-peer','-cert','-key','-output'] or argv[2] != 'send' or argv[6] != COMPETITOR+':55031' or argv[8] != MAC_IP+':55031':
             raise ValueError('competitor invocation differs from the fixed Reno sender')
     elif role == 'gridcast':
-        if len(argv) != 9 or argv[1] != 'send' or argv[3:5] != ['--listen=55030','--interface=data'] or not argv[5].startswith('--state-dir=/') or argv[6] != '--timeout=10m' or argv[7] not in ('--quic-controller=reno','--quic-controller=bbrv3') or argv[8] != ('--quic-ack=default' if argv[7]=='--quic-controller=reno' else '--quic-ack=conservative'):
+        if len(argv) != 9 or argv[1] != 'send' or argv[3:5] != ['--listen=55030','--interface=data'] or not argv[5].startswith('--state-dir=/') or argv[6] != '--timeout=10m' or argv[7] not in ('--quic-controller=reno','--quic-controller=bbrv3') or argv[8] not in (('--quic-ack=default','--quic-ack=conservative') if entry.get('ack619') is not None and argv[7]=='--quic-controller=reno' else (('--quic-ack=default',) if argv[7]=='--quic-controller=reno' else ('--quic-ack=conservative',))):
             raise ValueError('GridCast invocation differs from the registered deployment-policy sender')
     else:
         raise ValueError('unadmitted physical worker role')
+    if role=='gridcast':ack619_environment(entry)
     return argv
 
 
 def receiver_command(role, entry, invitation):
     argv = entry['argv'][:]
     if role == 'gridcast':
-        if len(argv) != 10 or argv[1:3] != ['receive','@invitation@'] or argv[3:5] != ['--direct=10.204.1.2:55030','--interface=en8'] or not argv[5].startswith('--state-dir=/') or not argv[6].startswith('--destination=/') or argv[7] != '--timeout=10m' or argv[8] not in ('--quic-controller=reno','--quic-controller=bbrv3') or argv[9] != ('--quic-ack=default' if argv[8]=='--quic-controller=reno' else '--quic-ack=conservative'):
+        if len(argv) != 10 or argv[1:3] != ['receive','@invitation@'] or argv[3:5] != ['--direct=10.204.1.2:55030','--interface=en8'] or not argv[5].startswith('--state-dir=/') or not argv[6].startswith('--destination=/') or argv[7] != '--timeout=10m' or argv[8] not in ('--quic-controller=reno','--quic-controller=bbrv3') or argv[9] not in (('--quic-ack=default','--quic-ack=conservative') if entry.get('ack619') is not None and argv[8]=='--quic-controller=reno' else (('--quic-ack=default',) if argv[8]=='--quic-controller=reno' else ('--quic-ack=conservative',))):
             raise ValueError('unregistered Mac GridCast receiver')
         if not isinstance(invitation,str) or not invitation or len(invitation)>4096 or '\0' in invitation or '\n' in invitation:
             raise ValueError('one fresh invitation required')
@@ -223,6 +236,7 @@ def receiver_command(role, entry, invitation):
             raise ValueError('unregistered Mac Reno receiver')
     else:
         raise ValueError('unsupported Mac receiver role')
+    if role=='gridcast':ack619_environment(entry)
     return argv
 
 
@@ -245,6 +259,8 @@ def validate_manifest(manifest,allow_generated=False):
         receiver_command(role,entry,'source-validation-placeholder')
         if not re.fullmatch('[0-9a-f]{64}',entry['sha256']):raise ValueError('missing Mac executable digest')
     if linux['gridcast']['argv'][7]!=mac['gridcast']['argv'][8]:raise ValueError('application controller arms differ')
+    if linux['gridcast']['argv'][8]!=mac['gridcast']['argv'][9]:raise ValueError('application ACK arms differ')
+    if ack619_environment(linux['gridcast']).get('GRIDCAST_ACK16_PROBE')!=ack619_environment(mac['gridcast']).get('GRIDCAST_ACK16_PROBE'):raise ValueError('application probe arms differ')
     input_digest(linux['router'],linux['router']['argv'][2],allow_generated)
     if coexist:
         l,m=linux['competitor'],mac['competitor']
@@ -401,6 +417,7 @@ def guarded_worker(owner,role,entry,argv,uid,caller,guard,competitor_config):
                         os.write(writefd,b'1');os.close(writefd)
                         os.set_inheritable(fd,True)
                         env={'HOME':caller.pw_dir,'USER':caller.pw_name,'PATH':'/usr/bin:/bin','LANG':'C'}
+                        if role=='gridcast':env.update(ack619_environment(entry))
                         caps='+net_raw' if role=='router' else '-all'
                         os.execve('/usr/bin/setpriv',['setpriv','--reuid',str(uid),'--regid',str(caller.pw_gid),'--init-groups','--no-new-privs','--bounding-set=-all'+(',+net_raw' if role=='router' else ''),'--inh-caps='+caps,'--ambient-caps='+caps,'--','/proc/self/fd/'+str(fd),*argv[1:]],env)
                     except BaseException:os._exit(125)

```

Recommendation: finish C, recheck the physical hosts before A/B, preserve the conservative budget clocks and native cleanup proof, and report any missing or inconclusive attribution explicitly. No default switch, negotiated ACK Frequency implementation, paid infrastructure or broader qualification is included.
