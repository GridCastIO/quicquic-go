#!/usr/bin/env python3
import json,os,pathlib,runpy,subprocess,sys
root=pathlib.Path(sys.argv[1]).resolve();sys.argv=[str(root/'run-c.py'),str(root),'library'];m=runpy.run_path(str(root/'run-c.py'))
command,ip,setup=[m[n] for n in ('command','ip','setup')]
rows=[]
for rtt in (40,600):
 for up in (100,10,4,2):
  ns_s='q619delay-s-'+str(os.getpid());ns_r='q619delay-r-'+str(os.getpid());created=[]
  try:
   for ns in (ns_s,ns_r):command(['ip','netns','add',ns]);created.append(ns)
   command(['ip','-n',ns_s,'link','add','veth-s','type','veth','peer','name','veth-r','netns',ns_r])
   setup(ns_s,'veth-s','198.18.61.1',100,rtt);setup(ns_r,'veth-r','198.18.61.2',up,rtt)
   warm=subprocess.check_output(ip(ns_s,'ping','-c','3','-i','.2','198.18.61.2'),text=True)
   measured=subprocess.check_output(ip(ns_s,'ping','-c','5','-i','.2','198.18.61.2'),text=True)
   row={'rtt_ms':rtt,'up_mbit':up,'warmup':warm,'measured':measured};rows.append(row)
   (root/'delay-calibration.json').write_text(json.dumps(rows,indent=2)+'\n');print(rtt,up,measured.splitlines()[-1],flush=True)
  finally:
   for ns in reversed(created):command(['ip','netns','del',ns])
command(['chown','1000:1000',root/'delay-calibration.json'])
