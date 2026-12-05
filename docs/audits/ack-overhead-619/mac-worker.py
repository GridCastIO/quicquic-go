#!/usr/bin/env python3
"""One issue #619 application child with native wait4 and optional scoped sampler."""
import hashlib,json,os,pathlib,signal,sys,time,threading,subprocess
from mac_child import Child
os.umask(0o077)
p=pathlib.Path(sys.argv[1]).resolve();config=json.loads(p.read_text());out=p.parent
binary=pathlib.Path(config['argv'][0])
if hashlib.sha256(binary.read_bytes()).hexdigest()!=config['binary_sha256']:raise RuntimeError('binary changed')
for key in ('stdout','stderr','receipt'):
 if (out/config[key]).exists():raise RuntimeError('refusing to overwrite process evidence')
trace=out/'trace';trace.mkdir()
env={**os.environ,'ACK619_TRACE_DIR':str(trace) if config.get('trace_enabled',True) else '','GRIDCAST_ACK16_PROBE':'1' if config['probe'] else '0','GOMAXPROCS':'4'}
child=None;monitor=None;monitor_done=threading.Event();requested=threading.Event();sampler=None;sampler_files=[];sampler_info={}
for sig in (signal.SIGTERM,signal.SIGINT,signal.SIGHUP):signal.signal(sig,lambda signum,frame:requested.set())
try:
 if config.get('host_sampler'):
  sampler_files=[(out/'host.plist').open('wb'),(out/'host-sampler.stderr').open('wb')]
  sampler_info['start_monotonic_ns']=time.monotonic_ns()
  sampler=subprocess.Popen(['/usr/bin/sudo','-n','/usr/local/libexec/quicquic-powermetrics','driver-stopped'],stdin=subprocess.PIPE,stdout=sampler_files[0],stderr=sampler_files[1],start_new_session=True)
  time.sleep(3.0)
 if requested.is_set():raise InterruptedError('stopped before application launch')
 with (out/config['stdout']).open('wb') as stdout,(out/config['stderr']).open('wb') as stderr:
  child=Child(config['argv'],stdout,stderr,env)
  (out/'worker-pid.json').write_text(json.dumps({'worker_pid':os.getpid(),'child_pid':child.pid,'config':str(p)})+'\n')
  def watch_stop():
   while not monitor_done.wait(.2):
    if requested.is_set() or (out/'stop.request').exists():
     child.terminate()
     try:child.wait(timeout=10)
     except subprocess.TimeoutExpired:child.kill();child.wait(timeout=10)
     return
  monitor=threading.Thread(target=watch_stop);monitor.start()
  try:child.wait(timeout=config['lifetime_seconds']+30)
  except BaseException:
   child.terminate()
   try:child.wait(timeout=10)
   except subprocess.TimeoutExpired:child.kill();child.wait(timeout=10)
   raise
  finally:
   if child.done.is_set():(out/config['receipt']).write_text(json.dumps(child.receipt(),indent=2)+'\n')
finally:
 monitor_done.set()
 if monitor:monitor.join()
 if child and not child.done.is_set():child.terminate();child.wait(timeout=10)
 if sampler:
  time.sleep(3.0)
  sampler_info['stop_begin_monotonic_ns']=time.monotonic_ns()
  sampler.stdin.close()
  try:sampler.wait(timeout=5);sampler_info.update(joined=True,exit=sampler.returncode,stopped_monotonic_ns=time.monotonic_ns())
  except subprocess.TimeoutExpired:sampler_info.update(joined=False,exit=None)
  for f in sampler_files:f.close()
  sampler_info['raw_sha256']=hashlib.sha256((out/'host.plist').read_bytes()).hexdigest()
  (out/'host-sampler.json').write_text(json.dumps(sampler_info,indent=2)+'\n')
