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
