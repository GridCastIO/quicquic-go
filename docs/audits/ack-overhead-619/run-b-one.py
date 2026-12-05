#!/usr/bin/env python3
# Frozen issue #619 adapter of the accepted physical-owner command transcript.
import json,subprocess,os,time,sys,re,shlex,hashlib,tarfile,datetime,io,shutil
from pathlib import Path
os.umask(0o077)
root=Path('/Users/OPERATOR/ack619-ab-20261205');infra=Path('/Volumes/worktrees/ack-overhead-619-infra/infra')
m=json.loads((root/'registration/manifest.json').read_text());slot=next(x for x in m['attempts'] if x['id']==sys.argv[1]);ident=slot['id']
assert ident in m['pending_attempt_ids']
budget_path=Path('/Volumes/data/experiments/ack-overhead-619/ab/ab-campaign.json');budget=json.loads(budget_path.read_text())
assert budget['status']=='A-complete','A must finish before B'
assert len(budget['attempts'])<48 and time.time()+2460<budget['start_epoch']+21600,'original A/B ceiling reached'
assert time.time()+2460<1796484335.8463674,'allocated DHCP lease cannot cover preparation and attempt'
# Pause before charging a slot while another native host admission is held.
provider='/Users/OPERATOR/.local/share/infra/wmi-provider-sources/95905d0df788dd08a8b8cc714e1849e0b347301e/provider-on-mac-sender.py'
provider_env={**os.environ,'GARM_PROVIDER_CONFIG_FILE':'/Users/OPERATOR/code/github.com/the-sarge/infra/.local/garm/local-mac-provider.conf'}
while True:
 held=[]
 for host in ('linux-host','mac-receiver'):
  check=subprocess.run([provider,'--export-host-admission-correlations',host],env=provider_env,capture_output=True,text=True,timeout=30)
  if check.returncode:raise RuntimeError('host admission inventory unavailable: '+host)
  if json.loads(check.stdout):held.append(host)
 if not held:break
 if time.time()+2460>=budget['start_epoch']+21600:raise RuntimeError('original A/B ceiling reached while waiting for hosts')
 print('paused before slot for occupied host admission: '+','.join(held),flush=True);time.sleep(30)
d=root/'attempts'/ident;d.mkdir(mode=0o700);(d/'trace').mkdir()
linux=Path('/home/OPERATOR/ack619-ab-20261205/attempts')/ident
subprocess.run(['ssh','linux-host','mkdir','-m','700',str(linux)],check=True)
subprocess.run(['ssh','linux-host','mkdir','-m','700',str(linux/'trace')],check=True)
(d/'input-manifest.json').write_bytes((root/'registration'/(ident+'.json')).read_bytes())
allocation=Path('/Volumes/worktrees/ack-overhead-619-infra/infra/.artifacts/infra/runs/run-20261205T072532.538803000Z/impairment/allocation.json')
(d/'allocation.json').write_bytes(allocation.read_bytes())
budget['attempts'].append({'id':ident,'venue':'B','repeat':slot['repeat'],'controller':slot['controller'],'ack':slot['ack'],'probe':slot['probe'],'start_epoch':time.time(),'status':'started'})
budget_path.write_text(json.dumps(budget,indent=2)+'\n')
for name,cmd in [('mac-interface',['ifconfig','en8']),('mac-processes',['ps','-axo','pid,pcpu,comm']),('linux-context',['ssh','linux-host','ip -j link show enp97s0; df -k /home/OPERATOR; ps -eo pid,psr,pcpu,comm --sort=-pcpu'])]:
 (d/(name+'.txt')).write_bytes(subprocess.check_output(cmd))
(d/'source-commit.txt').write_text(subprocess.check_output(['git','rev-parse','HEAD'],cwd=infra,text=True))
env=dict(os.environ,GOTOOLCHAIN='local',WIREMUX_IMPAIRMENT_PROVIDER='/Users/OPERATOR/.local/share/infra/wmi-provider-sources/95905d0df788dd08a8b8cc714e1849e0b347301e/provider-on-mac-sender.py',GARM_PROVIDER_CONFIG_FILE='/Users/OPERATOR/code/github.com/the-sarge/infra/.local/garm/local-mac-provider.conf')
ready=d/'fixture-ready.json';stop=d/'fixture-stop';workers=[];controller=None;custody=None;sampler=None;sampler_files=[];sampler_info={}
before=set(infra.glob('.artifacts/**/custody.json'))
def spawn(cmd,label,cwd=None):
 p=subprocess.Popen(cmd,cwd=cwd,env=env,stdout=(d/(label+'.stdout')).open('wb'),stderr=(d/(label+'.stderr')).open('wb'),start_new_session=True)
 (d/(label+'-pid.txt')).write_text(str(p.pid)+'\n');return p
def start_sampler():
 global sampler,sampler_files
 sampler_files=[(d/'host.plist').open('wb'),(d/'host-sampler.stderr').open('wb')];sampler_info['start_monotonic_ns']=time.monotonic_ns()
 sampler=subprocess.Popen(['sudo','-n','/usr/local/libexec/quicquic-powermetrics','driver-stopped'],stdin=subprocess.PIPE,stdout=sampler_files[0],stderr=sampler_files[1],start_new_session=True);time.sleep(3)
def stop_sampler():
 global sampler
 if sampler is None:return
 time.sleep(3);sampler_info['stop_begin_monotonic_ns']=time.monotonic_ns();sampler.stdin.close()
 try:sampler.wait(timeout=5);sampler_info.update(joined=True,exit=sampler.returncode,stopped_monotonic_ns=time.monotonic_ns())
 except subprocess.TimeoutExpired:sampler_info.update(joined=False,exit=None)
 for f in sampler_files:f.close()
 sampler_info['raw_sha256']=hashlib.sha256((d/'host.plist').read_bytes()).hexdigest();(d/'host-sampler.json').write_text(json.dumps(sampler_info,indent=2)+'\n');sampler=None

def copy_linux_metadata():
 dest=d/'linux-attempt';dest.mkdir();archive=d/'linux-attempt.tar.gz'
 code="import pathlib,tarfile,sys;p=pathlib.Path("+repr(str(linux))+");t=tarfile.open(fileobj=sys.stdout.buffer,mode='w|gz');[(t.add(f,arcname=str(f.relative_to(p)),recursive=False)) for f in p.rglob('*') if f.is_file() and not f.is_symlink() and not any(x in f.relative_to(p).parts for x in ('sender-state','receiver-state','published'))];t.close()"
 with archive.open('wb') as out:subprocess.run(['ssh','linux-host','python3','-c',shlex.quote(code)],stdout=out,check=True)
 with tarfile.open(archive) as t:t.extractall(dest,filter='data')
 code="import pathlib,hashlib,json;p=pathlib.Path("+repr(str(linux))+");print(json.dumps({str(f.relative_to(p)):hashlib.sha256(f.read_bytes()).hexdigest() for f in p.rglob('*') if f.is_file() and not f.is_symlink() and not any(x in f.relative_to(p).parts for x in ('sender-state','receiver-state','published'))}))"
 hashes=json.loads(subprocess.check_output(['ssh','linux-host','python3','-c',shlex.quote(code)]))
 for f,h in hashes.items():assert hashlib.sha256((dest/f).read_bytes()).hexdigest()==h
 (d/'linux-attempt-hashes.json').write_text(json.dumps(hashes,indent=2)+'\n')
try:
 controller=spawn(slot['fixture_command'],'controller',infra)
 while not ready.exists():
  if controller.poll() is not None:raise RuntimeError('fixture preparation failed before READY')
  time.sleep(.15)
 v=json.loads(ready.read_text());stage=v['stage'];macstage=v['mac_stage'];run=v['run_id'];custody=Path(v['attempt_binding_file']).parent/'custody.json'
 (d/'custody-pointer.txt').write_text(str(custody)+'\n')
 start_sampler()
 router=spawn(['ssh','linux-host','bash',stage+'/host.sh','physical-worker',run,'router'],'router-session');workers.append(router)
 sender=spawn(['ssh','linux-host','bash',stage+'/host.sh','physical-worker',run,'gridcast'],'sender-session');workers.append(sender)
 invitation=None
 while not invitation:
  text=(d/'sender-session.stdout').read_text(errors='replace');match=re.search(r'Invitation \(words\):\s*(.+)',text)
  if match:invitation=match[1].strip();break
  if sender.poll() is not None:raise RuntimeError('sender ended before invitation; inspect original process receipt')
  if controller.poll() is not None:raise RuntimeError('controller ended before sender invitation')
  time.sleep(.1)
 binding=Path(v['attempt_binding_file'])
 while not binding.exists():
  if controller.poll() is not None:raise RuntimeError('controller ended before Mac binding')
  time.sleep(.1)
 recv=spawn(['python3',macstage+'/mac_process.py','launch','--root',macstage+'/processes','--role','gridcast','--invitation',invitation],'mac-launch');recv.wait(timeout=10)
 if recv.returncode:raise RuntimeError('Mac receiver launch failed')
 rec=json.loads((d/'mac-launch.stdout').read_text());macpid=rec['pid']
 if slot['venue']=='B':
  c=spawn(['python3',macstage+'/mac_process.py','launch','--root',macstage+'/processes','--role','competitor'],'mac-competitor-launch');c.wait(timeout=10)
  if c.returncode:raise RuntimeError('Mac competitor launch failed')
  competitor=spawn(['ssh','linux-host','bash',stage+'/host.sh','physical-worker',run,'competitor'],'competitor-session');workers.append(competitor)
 while controller.poll() is None:
  # Mac child is independently observed/reaped by its owner; no signals are sent here.
  mac_present=subprocess.run(['ps','-p',str(macpid),'-o','pid='],capture_output=True).returncode==0
  if sender.poll() is not None and not mac_present:break
  if sender.poll() not in (None,0):break  # STOP and retain native custody/receipts before reporting failure
  time.sleep(1)
 stop.touch(exist_ok=False)
 controller.wait(timeout=150)
 if controller.returncode:raise RuntimeError('controller did not finish exact cleanup successfully')
 for index,p in enumerate(workers):
  p.wait(timeout=15);(d/('joined-worker-'+str(index)+'-exit.json')).write_text(json.dumps({'pid':p.pid,'exit':p.returncode})+'\n')
 (d/'controller-exit.json').write_text(json.dumps({'pid':controller.pid,'exit':controller.returncode})+'\n')
 state=json.loads(custody.read_text());assert not any(state.get(k) for k in ['held','staged','mac_held','mac_staged'])
 # Both owner-exported archives are hash-verified and retained with the original run.
 for label,name in [('linux-archive','export.json'),('mac-archive','mac-export.json')]:
  x=json.loads((custody.parent/name).read_text());arc=Path(x['path']);assert hashlib.sha256(arc.read_bytes()).hexdigest()==x['sha256'];(d/(label+'.tar')).write_bytes(arc.read_bytes());dest=d/label;dest.mkdir()
  with tarfile.open(arc) as t:t.extractall(dest,filter='data')
  (d/(label+'-export.json')).write_text(json.dumps(x,indent=2)+'\n')
 copy_linux_metadata()
 stop_sampler()
 published=d/'published';files=list(published.rglob('*')) if published.exists() else []
 payloads=[{'path':str(f),'bytes':f.stat().st_size,'sha256':hashlib.file_digest(f.open('rb'),'sha256').hexdigest()} for f in files if f.is_file()]
 summary={'id':ident,'run_id':run,'custody':str(custody),'controller_exit':controller.returncode,'sender_session_exit':sender.returncode,'published':payloads,'custody_released':True,'linux_attempt_copy_verified':True}
 (d/'summary.json').write_text(json.dumps(summary,indent=2)+'\n');print(json.dumps(summary),flush=True)
 code="import pathlib,shutil;p=pathlib.Path("+repr(str(linux))+");[(shutil.rmtree(p/n)) for n in ['sender-state','receiver-state','published'] if (p/n).is_dir()]"
 subprocess.run(['ssh','linux-host','python3','-c',shlex.quote(code)],check=True)
 if sender.returncode:raise RuntimeError('sender nonzero; no further slots')
 assert len(payloads)==1 and payloads[0]['sha256']==m['payloads'][str(slot['file_bytes'])],'integrity failure or incomplete file; no further slots'
 for name in ('published','receiver-state'):
  if (d/name).is_dir():shutil.rmtree(d/name)
except BaseException as error:
 (d/'execution-error.txt').write_text(str(error)+'\n');print(ident,'STOP:',str(error),flush=True)
 if ready.exists() and not stop.exists():stop.touch()
 if controller and controller.poll() is None:
  try:controller.wait(timeout=150)
  except subprocess.TimeoutExpired:print('controller still running; retain custody',flush=True)
 if custody is None:
  after=set(infra.glob('.artifacts/**/custody.json'));new=after-before
  if len(new)==1:custody=new.pop();(d/'custody-pointer.txt').write_text(str(custody)+'\n')
 if custody and custody.exists():
  state=json.loads(custody.read_text())
  if any(state.get(k) for k in ['held','staged','mac_held','mac_staged']):
   p=spawn(['task','wiremux-impairment:recover','RECORD='+str(custody)],'recovery',infra);p.wait(timeout=180);print('exact recovery exit',p.returncode,flush=True)
 raise
finally:
 stop_sampler()
 budget=json.loads(budget_path.read_text());row=budget['attempts'][-1]
 assert row['id']==ident
 row['end_epoch']=time.time();row['status']='completed' if (d/'summary.json').exists() and not (d/'execution-error.txt').exists() else 'failed-or-incomplete'
 row['summary_path']=str(d/'summary.json');budget_path.write_text(json.dumps(budget,indent=2)+'\n')
