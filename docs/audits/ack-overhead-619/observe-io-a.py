#!/usr/bin/env python3
"""Passive native disk context during the existing issue #619 A workload."""
import json,os,pathlib,selectors,signal,subprocess,time
os.umask(0o077)
root=pathlib.Path('/Volumes/data/experiments/ack-overhead-619/ab');budget=json.loads((root/'ab-campaign.json').read_text());deadline=budget['start_epoch']+budget['max_seconds'];requested=False
for sig in (signal.SIGTERM,signal.SIGINT,signal.SIGHUP):signal.signal(sig,lambda signum,frame:globals().__setitem__('requested',True))
start=time.time_ns();child=subprocess.Popen(['/usr/sbin/iostat','-d','-w','1','-c','21600'],stdout=subprocess.PIPE,stderr=(root/'io-observer.stderr').open('xb'),start_new_session=True)
(root/'io-observer-pid.json').write_text(json.dumps({'observer_pid':os.getpid(),'child_pid':child.pid,'start_unix_ns':start})+'\n');pending=b'';count=0
try:
 with (root/'io-context.jsonl').open('x') as out,selectors.DefaultSelector() as poll:
  poll.register(child.stdout,selectors.EVENT_READ)
  while not requested and time.time()<deadline and not (root/'io-observer.stop').exists():
   ready=poll.select(1)
   if not ready:
    if child.poll() is not None:break
    continue
   data=os.read(child.stdout.fileno(),65536)
   if not data:break
   pending+=data
   while b'\n' in pending:
    line,pending=pending.split(b'\n',1);out.write(json.dumps({'unix_ns':time.time_ns(),'iostat_line':line.decode()})+'\n');count+=1
   out.flush()
finally:
 if child.poll() is None:child.terminate()
 try:child.wait(timeout=5)
 except subprocess.TimeoutExpired:child.kill();child.wait(timeout=5)
 (root/'io-observer-receipt.json').write_text(json.dumps({'start_unix_ns':start,'end_unix_ns':time.time_ns(),'joined':True,'exit':child.returncode,'records':count,'trailing_bytes':len(pending),'note':'First numeric row is since boot; later rows are interval observations. Host-level I/O includes background work.'},indent=2)+'\n')
