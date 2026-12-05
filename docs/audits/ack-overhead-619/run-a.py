#!/usr/bin/env python3
"""Frozen issue #619 native Thunderbolt comparison; run after venue C."""
import hashlib,json,os,pathlib,re,shlex,shutil,subprocess,sys,time
os.umask(0o077)
ROOT=pathlib.Path('/Volumes/data/experiments/ack-overhead-619/ab')
REMOTE='/Users/OPERATOR/ack619-ab-20261205'
SOURCE=pathlib.Path('/Volumes/worktrees/ack-overhead-619/quicquic-go/docs/audits/ack-overhead-619')
def ssh(args,**kw):return subprocess.run(['ssh','-o','BatchMode=yes','mac-sender-tb',shlex.join(map(str,args))],check=True,**kw)
def upload(src,dest):subprocess.run(['scp',str(src),'mac-sender-tb:'+dest],check=True)
def remote_python(code):return subprocess.check_output(['ssh','-o','BatchMode=yes','mac-sender-tb','python3','-'],input=code.encode()).decode()
def save(d):
 p=ROOT/'ab-campaign.json';q=p.with_suffix('.tmp');q.write_text(json.dumps(d,indent=2)+'\n');q.replace(p)
def digest(p):
 h=hashlib.sha256()
 with pathlib.Path(p).open('rb') as f:
  while b:=f.read(8*1024*1024):h.update(b)
 return h.hexdigest()
def foreign():
 outputs=[]
 for host in ('local','mac-sender-tb'):
  args=['ps','-axo','pid,pcpu,comm']
  text=subprocess.check_output(args,text=True) if host=='local' else subprocess.check_output(['ssh','mac-sender-tb',shlex.join(args)],text=True)
  interface=subprocess.check_output(['ifconfig','bridge0'],text=True) if host=='local' else subprocess.check_output(['ssh',host,'ifconfig','bridge0'],text=True)
  outputs.append({'host':host,'unix_ns':time.time_ns(),'processes':text,'bridge0':interface})
  if not re.search(r'mtu 1500(?:\s|$)',interface) or 'status: active' not in interface:return outputs,True
  # This campaign uses uniquely named binaries. Other active transfer or
  # benchmark binaries cause a pause; ordinary background apps are retained.
  for line in text.splitlines()[1:]:
   parts=line.strip().split(None,2)
   if len(parts)!=3:continue
   pid,pcpu,comm=parts;name=pathlib.Path(comm).name
   if name in ('gridcast','iperf','iperf3','q1transfer','qgf-bench'):return outputs,True
   if name.endswith('.test'):
    query=['ps','-p',pid,'-o','args=']
    try:args=subprocess.check_output(query,text=True) if host=='local' else subprocess.check_output(['ssh',host,shlex.join(query)],text=True)
    except subprocess.CalledProcessError:continue
    if re.search(r'-test\.bench(?:=|\s+)\S+',args):return outputs,True
 return outputs,False

def prepare():
 ROOT.mkdir(exist_ok=False)
 ssh(['mkdir',REMOTE])
 for src,name in [(SOURCE/'mac-worker.py','mac-worker.py'),(SOURCE/'mac_child.py.txt','mac_child.py'),(pathlib.Path('/Volumes/data/experiments/ack-overhead-619/bin/gridcast-probe-v2-darwin'),'gridcast-probe-v2-darwin')]:
  shutil.copyfile(src,ROOT/name);upload(src,REMOTE+'/'+name)
 (ROOT/'gridcast-probe-v2-darwin').chmod(0o700);ssh(['chmod','700',REMOTE+'/gridcast-probe-v2-darwin'])
 d={'issue':619,'start_epoch':1796452320.0,'budget_clock_note':'A/B preparation conservatively charged from 2026-12-05 06:32 UTC, including overlapping source preparation during C.','attempts':[],'max_attempts':48,'max_seconds':21600,'source_bytes':16*1024**3,'binary_sha256':digest(ROOT/'gridcast-probe-v2-darwin'),'status':'preparing A; B uses remaining original A/B ceiling'};save(d)
 code="""import pathlib,random,hashlib,json
p=pathlib.Path(REMOTE)/'payload.bin';block=random.Random(619).randbytes(1024*1024);h=hashlib.sha256()
with p.open('xb') as f:
 for _ in range(16384):f.write(block);h.update(block)
expected=h.hexdigest();verify=hashlib.sha256()
with p.open('rb') as f:
 while data:=f.read(8*1024*1024):verify.update(data)
assert verify.hexdigest()==expected
print(json.dumps({'bytes':p.stat().st_size,'sha256':expected,'readback_verified':True}))
""".replace('REMOTE',repr(REMOTE))
 receipt=json.loads(remote_python(code));d.update(source_sha256=receipt['sha256']);save(d)
 print(json.dumps({'prepared':True,'source':receipt,'binary_sha256':d['binary_sha256']}),flush=True)

def run():
 d=json.loads((ROOT/'ab-campaign.json').read_text())
 if d['attempts']:raise RuntimeError('explicit resume required; preserve original attempt inventory')
 arms=[('reno','default',False),('reno','conservative',False),('bbrv3','conservative',False),('bbrv3','conservative',True)]
 schedule=[]
 for repeat in range(1,6):
  order=arms[(repeat-1)%4:]+arms[:(repeat-1)%4]
  for cc,ack,probe in order:
   schedule.append((repeat,cc,ack,probe,True))
   if repeat==1 and cc=='bbrv3' and not probe:schedule.append((0,cc,ack,False,False))
 for repeat,cc,ack,probe,record in schedule:
  if len(d['attempts'])>=48 or time.time()-d['start_epoch']>=21600-940:raise RuntimeError('original A/B ceiling reached')
  while True:
   context,busy=foreign()
   if not busy:break
   print('paused: foreign transfer/benchmark present; no new attempt',flush=True)
   if time.time()-d['start_epoch']>=21600-940:raise RuntimeError('original A/B ceiling reached while paused')
   time.sleep(10)
  ident=f"A-{len(d['attempts'])+1:02d}-r{repeat}-{cc}-"+('ack16' if probe or ack=='default' else 'ordinary')+('' if record else '-untraced')
  out=ROOT/'attempts'/ident;out.mkdir(parents=True);remote=REMOTE+'/attempts/'+ident;ssh(['mkdir','-p',remote+'/sender'])
  (out/'host-context-before.json').write_text(json.dumps(context,indent=2)+'\n')
  receiver=out/'receiver';receiver.mkdir()
  flags=['--quic-controller='+cc,'--quic-ack='+ack,'--timeout=15m','--no-cache']
  spec={'argv':[REMOTE+'/gridcast-probe-v2-darwin','send',REMOTE+'/payload.bin','--listen=55030','--interface=bridge0','--state-dir='+remote+'/sender/state',*flags],'binary_sha256':d['binary_sha256'],'probe':probe,'trace_enabled':record,'stdout':'stdout.txt','stderr':'stderr.txt','receipt':'receipt.json','lifetime_seconds':900}
  (out/'sender-config.json').write_text(json.dumps(spec)+'\n');upload(out/'sender-config.json',remote+'/sender/config.json')
  rec={'id':ident,'venue':'A','repeat':repeat,'controller':cc,'ack':ack,'probe':probe,'trace_enabled':record,'start_epoch':time.time(),'status':'started'};d['attempts'].append(rec);save(d)
  workers=[]
  try:
   sender=subprocess.Popen(['ssh','-o','BatchMode=yes','mac-sender-tb','python3',REMOTE+'/mac-worker.py',remote+'/sender/config.json'],stdout=(out/'sender-worker.stdout').open('wb'),stderr=(out/'sender-worker.stderr').open('wb'));workers.append(sender)
   until=time.monotonic()+90;invitation=None
   while time.monotonic()<until:
    text=remote_python("from pathlib import Path;p=Path("+repr(remote+'/sender/stdout.txt')+");print(p.read_text() if p.exists() else '')")
    m=re.search(r'Invitation \(words\):\s*(.+)',text)
    if m:invitation=m[1].strip();break
    if sender.poll() is not None:raise RuntimeError('sender exited before invitation')
    time.sleep(.2)
   if not invitation:raise RuntimeError('sender invitation timed out')
   rs={**spec,'host_sampler':True,'argv':[str(ROOT/'gridcast-probe-v2-darwin'),'receive',invitation,'--direct=198.51.100.1:55030','--interface=bridge0','--state-dir='+str(receiver/'state'),'--destination='+str(receiver/'published'),*flags]}
   (receiver/'config.json').write_text(json.dumps(rs)+'\n')
   recv=subprocess.Popen(['python3',str(ROOT/'mac-worker.py'),str(receiver/'config.json')],stdout=(out/'receiver-worker.stdout').open('wb'),stderr=(out/'receiver-worker.stderr').open('wb'));workers.append(recv)
   until=time.monotonic()+950
   while recv.poll() is None:
    if time.monotonic()>until:raise RuntimeError('receiver worker exceeded its bounded lifetime')
    try:recv.wait(timeout=10)
    except subprocess.TimeoutExpired:
     context,busy=foreign()
     if busy:
      (out/'foreign-overlap.json').write_text(json.dumps(context,indent=2)+'\n')
      raise RuntimeError('paused for a foreign benchmark; retain this charged attempt')
   sender.wait(timeout=40)
   payload=receiver/'published'/'payload.bin';good=payload.is_file() and payload.stat().st_size==d['source_bytes'] and digest(payload)==d['source_sha256']
   ssh(['tar','-czf',remote+'/sender-evidence.tar.gz','--exclude=state','-C',remote+'/sender','.'])
   subprocess.run(['scp','mac-sender-tb:'+remote+'/sender-evidence.tar.gz',str(out/'sender-evidence.tar.gz')],check=True)
   import tarfile
   with tarfile.open(out/'sender-evidence.tar.gz') as t:t.extractall(out/'sender',filter='data')
   source_receipt=json.loads((out/'sender'/'receipt.json').read_text());dest_receipt=json.loads((receiver/'receipt.json').read_text())
   bins=[]
   for p in (receiver/'trace').glob('*.json'):
    trace=json.loads(p.read_text())
    bins.extend(int(sec) for sec,b in trace['Bins'].items() if b.get('ReceivedDatagramBytes',0)>0 or b.get('ReceivedStreamBytes',0)>10000)
   span=max(bins)-min(bins) if bins else 0
   rec.update(status='completed' if good and sender.returncode==0 and recv.returncode==0 and (not record or span>=30) else 'incomplete',verified=good,published_bytes=payload.stat().st_size if payload.exists() else 0,receiver_seconds=dest_receipt['elapsed_seconds'],goodput_mbit=d['source_bytes']*8/dest_receipt['elapsed_seconds']/1e6 if good else None,transport_delivery_span_seconds=span,sender=source_receipt,receiver=dest_receipt)
   print(json.dumps(rec),flush=True)
   if rec['status']!='completed':raise RuntimeError('retained incomplete/short-duration result; disposition required before continuing')
   # Only reproducible data and this run's private working state are removed
   # after both children joined, content verified and evidence copied.
   shutil.rmtree(receiver/'published');shutil.rmtree(receiver/'state')
   ssh(['rm','-rf',remote+'/sender/state'])
  finally:
   if workers and any(p.poll() is None for p in workers):
    (receiver/'stop.request').touch(exist_ok=True)
    ssh(['touch',remote+'/sender/stop.request'])
    for p in workers:p.wait(timeout=20)
   rec['end_epoch']=time.time();save(d)
 d['status']='A-complete';save(d)
if sys.argv[1]=='prepare':prepare()
elif sys.argv[1]=='run':run()
else:raise RuntimeError('prepare or run required')
