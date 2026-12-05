#!/usr/bin/env python3
"""Finite issue #619 B-02..B-20 transcript; no retry or expanded inventory."""
import json,pathlib,signal,subprocess,sys,time
root=pathlib.Path('/Users/OPERATOR/ack619-ab-20261205');source=pathlib.Path(__file__).resolve().parent;budget_path=pathlib.Path('/Volumes/data/experiments/ack-overhead-619/ab/ab-campaign.json');manifest=json.loads((root/'registration/manifest.json').read_text());budget=json.loads(budget_path.read_text())
first=[a for a in budget['attempts'] if a['venue']=='B'];assert len(first)==1 and first[0]['id']==manifest['attempts'][0]['id'] and first[0]['status']=='completed','explicit disposition/resume required'
record_path=root/'B-driver.json';assert not record_path.exists();requested=False
for sig in (signal.SIGINT,signal.SIGTERM,signal.SIGHUP):signal.signal(sig,lambda signum,frame:globals().__setitem__('requested',True))
record={'started_unix_ns':time.time_ns(),'registered_ids':[a['id'] for a in manifest['attempts'][1:]],'completed':[],'status':'running'}
def save():
 q=record_path.with_suffix('.tmp');q.write_text(json.dumps(record,indent=2)+'\n');q.replace(record_path)
save()
try:
 for slot in manifest['attempts'][1:]:
  if requested:raise InterruptedError('stopped before next registered slot')
  ident=slot['id'];print('starting registered '+ident,flush=True);child=subprocess.Popen([sys.executable,str(source/'run-b-one.py'),ident]);record.update(current_id=ident,current_pid=child.pid);save();forwarded=False
  while child.poll() is None:
   if requested and not forwarded:child.send_signal(signal.SIGINT);forwarded=True
   try:child.wait(timeout=1)
   except subprocess.TimeoutExpired:pass
  if child.returncode:raise RuntimeError(ident+' stopped with helper exit '+str(child.returncode))
  d=root/'attempts'/ident;mac=json.loads((d/'mac-archive/processes/complete.json').read_text());linux=json.loads((d/'linux-archive/gridcast-process.json').read_text());assert mac['all_children_joined'] and all(c['exit']==0 for c in mac['children'].values()) and linux['exit']==0 and linux['status']=='joined'
  args=[sys.executable,str(source/'gridcast-receipt-checker.py.txt'),'--sender',str(d/'linux-attempt/competitor.json'),'--receiver',str(d/'competitor.json'),'--router',str(d/'linux-attempt/router.json'),'--application',str(d/'linux-archive/gridcast-process.json')]
  result=subprocess.run(args,capture_output=True,text=True);(d/'reconciliation.json').write_text(result.stdout);(d/'reconciliation.stderr').write_text(result.stderr)
  if result.returncode:raise RuntimeError(ident+' retained inconclusive receipt; explicit disposition required')
  record['completed'].append(ident);save();print('reconciled '+ident,flush=True)
  if requested:raise InterruptedError('stopped after joined registered slot')
 budget=json.loads(budget_path.read_text());rows=[a for a in budget['attempts'] if a['venue']=='B'];assert len(rows)==20 and all(a['status']=='completed' for a in rows);budget['status']='B-complete';budget_path.write_text(json.dumps(budget,indent=2)+'\n');record['status']='B-complete'
except BaseException as error:
 record['status']='stopped';record['error']=str(error);raise
finally:record['ended_unix_ns']=time.time_ns();save()
