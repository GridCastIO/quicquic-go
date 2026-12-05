#!/usr/bin/env python3
"""Issue #619 Linux host context; host counters are not focal-process attribution."""
import json,pathlib,re,statistics,sys
records=[json.loads(line) for line in pathlib.Path(sys.argv[1]).read_text().splitlines()]
manifest=json.loads(pathlib.Path(sys.argv[2]).read_text());intervals=[]
def cpus(r):
 return {line.split()[0]:list(map(int,line.split()[1:9])) for line in r['cpu_stat'].splitlines() if re.match(r'^cpu(?:[0-9]+)? ',line)}
def disks(r):
 return {x[2]:list(map(int,x[3:])) for line in r['diskstats'].splitlines() if (x:=line.split()) and re.fullmatch(r'nvme[0-9]+n[0-9]+',x[2])}
for a,b in zip(records,records[1:]):
 dt=(b['unix_ns']-a['unix_ns'])/1e9;ca,cb=cpus(a),cpus(b);busy={}
 for core,va in ca.items():
  delta=[y-x for x,y in zip(va,cb[core])];total=sum(delta)
  if total>0:busy[core]=(total-delta[3]-delta[4])/total
 da,db=disks(a),disks(b);ds={}
 for name,va in da.items():
  vb=db[name];ds[name]={'read_mib_s':(vb[2]-va[2])*512/dt/1024**2,'write_mib_s':(vb[6]-va[6])*512/dt/1024**2,'io_time_fraction':(vb[9]-va[9])/1000/dt}
 intervals.append({'start_epoch':a['unix_ns']/1e9,'end_epoch':b['unix_ns']/1e9,'busy':busy,'disks':ds})
rows=[]
for r in manifest['attempts']:
 if not r.get('analysis_eligible') or r['repeat']==0:continue
 selected=[x for x in intervals if x['start_epoch']>=r['start_epoch'] and x['end_epoch']<=r['end_epoch']]
 result={'id':r['id'],'covered_intervals':len(selected),'full_trial_bracketed':records[0]['unix_ns']/1e9<=r['start_epoch'] and records[-1]['unix_ns']/1e9>=r['end_epoch']}
 if selected:
  duration=sum(x['end_epoch']-x['start_epoch'] for x in selected)
  result['covered_seconds']=duration
  result['mean_host_busy_fraction']=sum((x['end_epoch']-x['start_epoch'])*x['busy']['cpu'] for x in selected)/duration
  result['maximum_sample_host_busy_fraction']=max(x['busy']['cpu'] for x in selected)
  result['maximum_sample_any_logical_core_busy_fraction']=max(v for x in selected for k,v in x['busy'].items() if k!='cpu')
  result['disk_summary']={name:{k:statistics.mean(x['disks'][name][k] for x in selected) for k in selected[0]['disks'][name]} for name in selected[0]['disks']}
 rows.append(result)
output={'samples':len(records),'start_unix_ns':records[0]['unix_ns'],'end_unix_ns':records[-1]['unix_ns'],'rows':rows,'limitations':['Whole-host counters include this campaign and unrelated background activity. AMD host has homogeneous cores; logical-core residency does not distinguish independent physical capacity.','Collector began after the earliest corrected trials; uncovered intervals remain unavailable.','Block-device counters include background work and may reflect cache writeback; they are not application storage-stage timings.']}
text=json.dumps(output,indent=2)+'\n'
if len(sys.argv)>3:pathlib.Path(sys.argv[3]).write_text(text)
else:print(text)
