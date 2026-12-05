#!/usr/bin/env python3
"""Frozen issue #619 per-core Apple residency summary; never calls clusters busy merely awake."""
import datetime,json,math,pathlib,plistlib,re,sys
raw=pathlib.Path(sys.argv[1]).read_bytes();records=[];tail=0
chunks=raw.split(bytes([0]))
for i,chunk in enumerate(chunks):
 if not chunk.strip():continue
 try:r=plistlib.loads(chunk.strip())
 except Exception:
  if i==len(chunks)-1:tail=len(chunk);continue
  raise
 records.append(r)
active={};core_class={};elapsed=0;sets=[]
for r in records:
 delta=r['elapsed_ns'];assert r['is_delta'] is True and isinstance(delta,int) and delta>0;elapsed+=delta;seen=set()
 for cluster in r['processor']['clusters']:
  match=re.fullmatch(r'([EP])(?:[0-9]+)?-Cluster',cluster['name']);assert match
  for core in cluster['cpus']:
   ident=core['cpu'];assert ident not in seen;seen.add(ident);core_class[ident]=match[1]
   idle,down=core['idle_ratio'],core['down_ratio'];assert 0<=idle<=1 and 0<=down<=1 and idle+down<=1+1e-9
   active[ident]=active.get(ident,0)+delta*max(0,1-idle-down)
 sets.append(seen)
assert records and all(x==sets[0] for x in sets)
cores={str(k):{'class':core_class[k],'active_residency':v/elapsed} for k,v in active.items()}
classes={c:sum(v['active_residency'] for v in cores.values() if v['class']==c)/sum(v['class']==c for v in cores.values()) for c in ('E','P')}
result={'records':len(records),'tail_bytes':tail,'elapsed_seconds':elapsed/1e9,'cores':cores,'mean_core_active_residency_by_class':classes,'note':'Per-core residency, not cluster-awake residency. Sample-window coverage is a separate check.'}
first_end=records[0]['timestamp'].replace(tzinfo=datetime.timezone.utc).timestamp()
last_end=records[-1]['timestamp'].replace(tzinfo=datetime.timezone.utc).timestamp()
result['sample_window_start_latest_unix_ns']=int((first_end+1)*1e9)-records[0]['elapsed_ns']
result['sample_window_end_earliest_unix_ns']=int(last_end*1e9)
result['timestamp_resolution_note']='plist UTC dates have one-second precision; coverage bounds conservatively allow one second at the first endpoint.'
print(json.dumps(result,indent=2))
