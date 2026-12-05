# Corrected runnable registration for issue #619

This supersedes the initial venue-C queue implementation while retaining all six charged initial attempts as excluded. The owner-approved two-guard wiremux probe, pinned application/controller/dependencies, 1 GiB dataset/hash, rates, RTTs, five repeats, 15-minute run lifetime and all original ceilings remain unchanged. The actual corrected runner is included below. Egress TBF has its default byte FIFO with exactly max(3,000 bytes, ceil(rate × full RTT / 8)) capacity. Its burst is max(1,500 bytes, one millisecond at the direction's configured rate). Independent ingress IFB netem adds only half the RTT; its finite conservative propagation storage had zero drops in every calibration. Offloads are disabled on the owned veth/IFB interfaces; no physical-interface settings change.

The calibrated UDP payload rates below exclude UDP/IP/Ethernet overhead. A 64-byte payload occupies 106 accounted bytes on this veth path, so its expected payload fraction is 64/106 of the configured cap. These observed small-packet rates match that fraction at each reverse cap. Larger-packet rates also retain measured shaper/timer effects rather than being replaced by nominal rates. Warm ping excludes the separately retained neighbor-discovery probes.

| RTT ms | Uplink cap Mbit/s | Forward 1400-byte payload Mbit/s | Reverse 1400-byte payload Mbit/s | Reverse 64-byte payload Mbit/s | Warm mean RTT ms |
| ---: | ---: | ---: | ---: | ---: | ---: |
| 40 | 100 | 97.089 | 97.082 | 60.377 | 40.702 |
| 40 | 10 | 97.089 | 9.714 | 6.038 | 40.772 |
| 40 | 4 | 97.082 | 3.883 | 2.415 | 40.815 |
| 40 | 2 | 97.089 | 1.941 | 1.208 | 40.706 |
| 600 | 100 | 97.089 | 97.089 | 60.377 | 600.671 |
| 600 | 10 | 97.082 | 9.699 | 6.038 | 600.904 |
| 600 | 4 | 97.089 | 3.659 | 2.415 | 600.553 |
| 600 | 2 | 97.089 | 1.897 | 1.208 | 600.785 |

Six affected attempts plus fifty corrected matrix attempts and one corrected untraced control total 57 planned charged C attempts. The cap remains 60 attempts and six hours charged from 06:12 UTC. No new attempt is admitted unless its whole lifetime and cleanup fit inside that existing time. Original whole-campaign limits remain 108 charged attempts and twelve hours. The correction consumes the existing replacement margin; it does not reset any clock or counter.

Corrected C and future A/B builds also retain the pinned fork's already-emitted, once-per-second BBR diagnostic messages, allowing sampled pacing and phase observations. This is a recorder-only field/case addition; it changes no protocol behavior. The v1 collector discarded these messages, so its missing observations remain missing. The pinned diagnostics do not expose a bandwidth estimate, and one-second phase samples cannot prove that every short ProbeRTT episode was observed. No zero is substituted for an unavailable observation.

V2 binary SHA-256 values:

```json
{
  "linux": "64e2b6a64f976bdd7efe8cf631b432a807a88c4c773627214ae866e194658b30",
  "darwin": "96ed459be243b6e6cdad8d10c8a9932b9da3d91e9fb33fb881475e1e0aad1d1b"
}

```

Application commands and process environments remain as in the original execution registration, with executable name `gridcast-probe-v2-linux`. The corrected entry point is:

```sh
ssh linux-host 'sudo -n python3 /var/tmp/ack619-20261205-0612/run-c-v2.py /var/tmp/ack619-20261205-0612 run'
```

The corrected frozen driver source:

```python
#!/usr/bin/env python3
"""Frozen, finite issue #619 venue-C driver. Run as root in its owned scratch directory."""
import hashlib,json,math,os,pathlib,re,signal,subprocess,sys,threading,time
ROOT=pathlib.Path(sys.argv[1]).resolve()
MODE=sys.argv[2]
BIN=ROOT/'gridcast-probe-v2-linux'
PAYLOAD=ROOT/'payload.bin'
MANIFEST=ROOT/'campaign.json'

def command(args,**kw):
    return subprocess.run([str(a) for a in args],check=True,**kw)
def ip(ns,*args): return ['ip','netns','exec',ns,*map(str,args)]
def read_json(): return json.loads(MANIFEST.read_text())
def save(d):
    q=MANIFEST.with_suffix('.tmp');q.write_text(json.dumps(d,indent=2)+'\n');q.replace(MANIFEST)
def sha(p):
    h=hashlib.sha256()
    with p.open('rb') as f:
        while b:=f.read(8*1024*1024):h.update(b)
    return h.hexdigest()
def setup(ns,iface,addr,rate,rtt):
    command(['ip','-n',ns,'addr','add',addr+'/30','dev',iface])
    command(['ip','-n',ns,'link','set','lo','up'])
    command(['ip','-n',ns,'link','set',iface,'mtu','1500','up'])
    command(ip(ns,'ethtool','-K',iface,'gro','off','gso','off','tso','off'),stdout=subprocess.DEVNULL)
    # Egress TBF owns a byte-counted one-BDP FIFO. Ingress IFB on the
    # opposite endpoint owns propagation delay, separately from this FIFO.
    limit=max(3000,math.ceil(rate*1e6*rtt/1000/8))
    burst=max(1500,math.ceil(rate*1e6/8*.001))
    command(ip(ns,'tc','qdisc','add','dev',iface,'root','handle','1:','tbf','rate',str(rate)+'mbit','burst',burst,'limit',limit))
    return {'rate_mbit':rate,'delay_ms':rtt/2,'fifo_limit_bytes':limit,'burst_bytes':burst,'mtu':1500,'queue_note':'egress TBF byte FIFO; propagation in opposite endpoint ingress IFB'}
def add_ingress_delay(ns,iface,incoming_rate,rtt):
    command(['ip','-n',ns,'link','add','delay-in','type','ifb'])
    command(['ip','-n',ns,'link','set','delay-in','up'])
    command(ip(ns,'ethtool','-K','delay-in','gro','off','gso','off','tso','off'),stdout=subprocess.DEVNULL)
    # Conservative finite storage for packets in flight, even at minimum
    # Ethernet frame sizes; it is not the bottleneck service queue.
    packet_limit=1024+math.ceil(incoming_rate*1e6/8*(rtt/2/1000)/42*4)
    command(ip(ns,'tc','qdisc','add','dev','delay-in','root','netem','limit',packet_limit,'delay',str(rtt/2)+'ms'))
    command(ip(ns,'tc','qdisc','add','dev',iface,'clsact'))
    command(ip(ns,'tc','filter','add','dev',iface,'ingress','matchall','action','mirred','egress','redirect','dev','delay-in'))
    return {'delay_ms':rtt/2,'propagation_packet_limit':packet_limit}

def snapshot(ns,iface):
    return json.loads(subprocess.check_output(ip(ns,'tc','-j','-s','-d','qdisc','show','dev',iface)))
def child(ns,role,out,args,probe,trace_enabled=True):
    trace=out/(role+'-trace');trace.mkdir()
    env={**os.environ,'ACK619_TRACE_DIR':str(trace) if trace_enabled else '','GRIDCAST_ACK16_PROBE':'1' if probe else '0','QUIC_GO_DISABLE_GSO':'true','QUIC_GO_DISABLE_ECN':'true','GOMAXPROCS':'4'}
    log=(out/(role+'.log')).open('w')
    argv=ip(ns,'/usr/bin/time','-v','-o',out/(role+'.time'),BIN,*args)
    p=subprocess.Popen(argv,stdout=log,stderr=subprocess.STDOUT,env=env,start_new_session=True)
    log.close()
    return p

def one(index,repeat,up,rtt,probe,trace_enabled=True):
    d=read_json();now=time.time()
    if len(d['attempts'])>=60 or now-d['setup_start_epoch']>=21600-940:raise RuntimeError('Venue C ceiling reached; no further attempts')
    name=f'{index:02d}-r{repeat}-u{up}-rtt{rtt}-'+('ack16' if probe else 'ordinary')+('' if trace_enabled else '-untraced')
    out=ROOT/'runs'/name;out.mkdir(parents=True)
    record={'index':index,'id':name,'repeat':repeat,'uplink_mbit':up,'rtt_ms':rtt,'probe':probe,'trace_enabled':trace_enabled,'profile_version':'byte-fifo-v2','analysis_eligible':True,'start_epoch':now,'status':'started'}
    d['attempts'].append(record);save(d)
    ns_s='q619s-'+str(os.getpid());ns_r='q619r-'+str(os.getpid())
    created=[];children=[];stopped=threading.Event();sampler=None;sampling_errors=[]
    try:
        for ns in (ns_s,ns_r):command(['ip','netns','add',ns]);created.append(ns)
        command(['ip','-n',ns_s,'link','add','veth-s','type','veth','peer','name','veth-r','netns',ns_r])
        profile={'forward':setup(ns_s,'veth-s','198.18.61.1',100,rtt),'reverse':setup(ns_r,'veth-r','198.18.61.2',up,rtt)}
        profile['sender_ingress']=add_ingress_delay(ns_s,'veth-s',up,rtt)
        profile['receiver_ingress']=add_ingress_delay(ns_r,'veth-r',100,rtt)
        (out/'profile.json').write_text(json.dumps(profile,indent=2)+'\n')
        command(ip(ns_s,'ping','-c','3','-i','0.2','198.18.61.2'),stdout=(out/'ping.txt').open('w'))
        def sample_unchecked():
            with (out/'queues.jsonl').open('w') as f:
                while not stopped.is_set():
                    for direction,ns,iface in [('forward',ns_s,'veth-s'),('reverse',ns_r,'veth-r'),('forward-delay',ns_r,'delay-in'),('reverse-delay',ns_s,'delay-in')]:
                        start=time.time_ns();q=snapshot(ns,iface)
                        f.write(json.dumps({'direction':direction,'start_ns':start,'end_ns':time.time_ns(),'qdiscs':q})+'\n');f.flush()
                    stopped.wait(.5)
        def sample():
            try:sample_unchecked()
            except BaseException as e:sampling_errors.append(str(e))
        sampler=threading.Thread(target=sample);sampler.start()
        common=['--quic-controller=bbrv3','--quic-ack=conservative','--timeout=15m','--no-cache']
        sender=child(ns_s,'sender',out,['send',str(PAYLOAD),'--listen=55030','--interface=veth-s','--state-dir',str(out/'sender-state'),*common],probe,trace_enabled);children.append(sender)
        invitation=None;until=time.monotonic()+45
        while time.monotonic()<until:
            text=(out/'sender.log').read_text(errors='replace')
            m=re.search(r'Invitation \(words\):\s*(.+)',text)
            if m:invitation=m[1].strip();break
            if sender.poll() is not None:raise RuntimeError('sender exited before invitation')
            time.sleep(.05)
        if not invitation:raise RuntimeError('no invitation in 45 seconds')
        receiver_start=time.monotonic()
        receiver=child(ns_r,'receiver',out,['receive',invitation,'--direct=198.18.61.1:55030','--interface=veth-r','--state-dir',str(out/'receiver-state'),'--destination',str(out/'published'),*common],probe,trace_enabled);children.append(receiver)
        rc=receiver.wait(timeout=930);elapsed=time.monotonic()-receiver_start
        sc=sender.wait(timeout=30)
        published=out/'published'/'payload.bin'
        good=published.is_file() and published.stat().st_size==1073741824 and sha(published)==read_json()['payload_sha256']
        record.update(receiver_exit=rc,sender_exit=sc,receiver_seconds=elapsed,verified=good,published_bytes=published.stat().st_size if published.exists() else 0,status='completed' if good and rc==0 and sc==0 else 'incomplete',goodput_mbit=1073741824*8/elapsed/1e6 if good else None)
        if sampling_errors:raise RuntimeError('queue sampler failed: '+repr(sampling_errors))
        for role in (('sender','receiver') if trace_enabled else ()):
            traces=list((out/(role+'-trace')).glob('*.json'))
            if not traces:raise RuntimeError(role+' trace did not finalize')
            for trace in traces:json.loads(trace.read_text())
        if not good or rc or sc:raise RuntimeError('incomplete attempt; retained evidence; operator disposition required')
        print(json.dumps({k:v for k,v in record.items() if k not in ('start_epoch',)}),flush=True)
    except BaseException as e:
        record.setdefault('status','failed');record['error']=str(e)
        if record['status']=='started':record['status']='failed'
        raise
    finally:
        for p in children:
            if p.poll() is None:
                os.killpg(p.pid,signal.SIGTERM)
                try:p.wait(timeout=10)
                except subprocess.TimeoutExpired:os.killpg(p.pid,signal.SIGKILL);p.wait()
        stopped.set()
        if sampler:
            sampler.join(timeout=10)
            if sampler.is_alive():raise RuntimeError('queue sampler failed to join')
        for ns in reversed(created):
            for _ in range(100):
                pids=subprocess.check_output(['ip','netns','pids',ns],text=True).split()
                if not pids:break
                time.sleep(.1)
            if pids:raise RuntimeError('owned namespace has surviving processes; manual cleanup required: '+ns)
            command(['ip','netns','del',ns])
        record['end_epoch']=time.time();record['cleanup_complete']=True
        d=read_json();d['attempts'][-1]=record;save(d)
        command(['chown','-R',str(d['owner_uid'])+':'+str(d['owner_gid']),out])

if MODE=='prepare':
    if PAYLOAD.exists():raise RuntimeError('refusing to overwrite dataset')
    # Fixed deterministic high-entropy 1 MiB block, repeated 1024 times; no compression.
    import random
    block=random.Random(619).randbytes(1024*1024)
    with PAYLOAD.open('wb') as f:
        for _ in range(1024):f.write(block)
    d=read_json();d['payload_sha256']=sha(PAYLOAD);d['payload_bytes']=PAYLOAD.stat().st_size;save(d)
    print(json.dumps({'bytes':d['payload_bytes'],'sha256':d['payload_sha256']}))
elif MODE=='run':
    if os.geteuid()!=0:raise RuntimeError('root required for disposable namespaces')
    d=read_json()
    if not d.get('probe_approved') or not d.get('probe_build_sha256'):raise RuntimeError('probe permission and pinned probe build are pending; no application attempt started')
    if sha(BIN)!=d['probe_build_sha256']:raise RuntimeError('probe binary digest differs from registration')
    if any(a.get('analysis_eligible',True) for a in d['attempts']):raise RuntimeError('corrected campaign requires all previous attempts explicitly dispositioned')
    index=len(d['attempts']);first_corrected=index+1
    for repeat in range(1,6):
        cells=[(u,r) for r in (40,600) for u in (100,10,4,2)]
        if repeat%2==0:cells.reverse()
        for up,rtt in cells:
            arms=([False,True] if repeat%2 else [True,False]) if up==2 else [False]
            for probe in arms:
                index+=1;one(index,repeat,up,rtt,probe)
                if index==first_corrected:
                    index+=1;one(index,0,100,40,False,False)
elif MODE!='library':raise RuntimeError('unknown mode')

```

The only diagnostic source delta from the already published probe collector is a `BBRDiagnostics string` field in each second bin and a `qlog.DebugEvent` case retaining `e.Message` when `e.EventName == "congestion_control"`. The complete v2 recorder is retained in the campaign's source artifact. No application or QUIC controller source changes.

Recommendation: continue the corrected matrix, retain the affected initial attempts separately, and assess ACK Frequency proposal #645 only from the eligible measurements and explicit missing evidence.
