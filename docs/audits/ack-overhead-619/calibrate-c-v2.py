#!/usr/bin/env python3
import json,os,pathlib,runpy,subprocess,sys,time
root=pathlib.Path(sys.argv[1]).resolve()
sys.argv=[str(root/'run-c-v2.py'),str(root),'library']
m=runpy.run_path(str(root/'run-c-v2.py'))
command,ip,setup,snapshot,add_ingress_delay=[m[n] for n in ('command','ip','setup','snapshot','add_ingress_delay')]
sink="""import json,socket,time,sys
s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM);s.setsockopt(socket.SOL_SOCKET,socket.SO_RCVBUF,16777216);s.bind(('0.0.0.0',60019));s.settimeout(.1)
start=time.monotonic();count=packets=0
while time.monotonic()-start<3.5:
 try:data=s.recv(2048)
 except socket.timeout:continue
 now=time.monotonic()-start
 if 1<=now<2.5:count+=len(data);packets+=1
print(json.dumps({'payload_bytes_1_to_2_5_seconds':count,'packets':packets,'payload_mbit_per_second':count*8/1.5/1e6}))
"""
source="""import socket,time,sys
s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM);s.connect((sys.argv[1],60019));data=b'x'*int(sys.argv[2]);end=time.monotonic()+3
while time.monotonic()<end:
 for _ in range(32):s.send(data)
"""
all_results=[]
for rtt in (40,600):
 for up in (100,10,4,2):
  names=['q619cal-s-'+str(os.getpid()),'q619cal-r-'+str(os.getpid())];created=[]
  try:
   for ns in names:command(['ip','netns','add',ns]);created.append(ns)
   ns_s,ns_r=names
   command(['ip','-n',ns_s,'link','add','veth-s','type','veth','peer','name','veth-r','netns',ns_r])
   row={'rtt_ms':rtt,'up_mbit':up,'forward_profile':setup(ns_s,'veth-s','198.18.61.1',100,rtt),'reverse_profile':setup(ns_r,'veth-r','198.18.61.2',up,rtt)}
   row['sender_ingress']=add_ingress_delay(ns_s,'veth-s',up,rtt);row['receiver_ingress']=add_ingress_delay(ns_r,'veth-r',100,rtt)
   subprocess.check_output(ip(ns_s,'ping','-c','3','-i','.2','198.18.61.2'))
   row['ping']=subprocess.check_output(ip(ns_s,'ping','-c','3','-i','.2','198.18.61.2'),text=True)
   for direction,src,dst,address,size in [('forward',ns_s,ns_r,'198.18.61.2',1400),('reverse',ns_r,ns_s,'198.18.61.1',1400),('reverse-small',ns_r,ns_s,'198.18.61.1',64)]:
    receiver=subprocess.Popen(ip(dst,'python3','-c',sink),stdout=subprocess.PIPE,text=True)
    time.sleep(.15)
    sender=subprocess.Popen(ip(src,'python3','-c',source,address,str(size)))
    sender.wait(timeout=5)
    output=receiver.communicate(timeout=5)[0]
    if sender.returncode or receiver.returncode:raise RuntimeError('calibration worker failed')
    row[direction+'_calibration']=json.loads(output)
   row['forward_final_qdisc']=snapshot(ns_s,'veth-s');row['reverse_final_qdisc']=snapshot(ns_r,'veth-r');row['forward_delay_qdisc']=snapshot(ns_r,'delay-in');row['reverse_delay_qdisc']=snapshot(ns_s,'delay-in')
   all_results.append(row)
   (root/'calibration-v2.json').write_text(json.dumps(all_results,indent=2)+'\n')
   print(json.dumps({'rtt':rtt,'uplink':up,'forward_payload_mbit':row['forward_calibration']['payload_mbit_per_second'],'reverse_payload_mbit':row['reverse_calibration']['payload_mbit_per_second']}),flush=True)
  finally:
   for ns in reversed(created):command(['ip','netns','del',ns])
command(['chown','1000:1000',root/'calibration-v2.json'])
