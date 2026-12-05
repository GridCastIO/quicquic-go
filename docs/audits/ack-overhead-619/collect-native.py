#!/usr/bin/env python3
"""Freeze private native metadata after all application and fixture owners joined."""
import hashlib,io,json,os,pathlib,tarfile,time
os.umask(0o077)
base=pathlib.Path('/Volumes/data/experiments/ack-overhead-619');a=base/'ab';b=pathlib.Path('/Users/OPERATOR/ack619-ab-20261205');budget=json.loads((a/'ab-campaign.json').read_text());assert budget['status']=='B-complete'
out=base/'native-archives';out.mkdir(exist_ok=False);items=[]
for venue,root in [('A',a),('B',b)]:
 archive=out/(venue+'-metadata.tar.gz')
 with tarfile.open(archive,'x:gz') as t:
  data=(json.dumps(budget,indent=2)+'\n').encode();info=tarfile.TarInfo('ab-campaign.json');info.size=len(data);info.mode=0o600;t.addfile(info,io.BytesIO(data))
  roots=[root/'attempts']+([root/'preflight'] if venue=='A' else [root/'registration'])
  for start in roots:
   for p in sorted(start.rglob('*')):
    rel=p.relative_to(root)
    if not p.is_file() or p.is_symlink() or any(x in rel.parts for x in ('state','published','sender-state','receiver-state','__pycache__')):continue
    if rel.parts[0]=='attempts' and not rel.parts[1].startswith(venue+'-'):continue
    t.add(p,arcname=str(rel),recursive=False)
  for name in (['io-context.jsonl','io-observer-receipt.json','io-observer-pid.json'] if venue=='A' else ['B-driver.json']):
   if (root/name).exists():t.add(root/name,arcname=name,recursive=False)
 items.append({'venue':venue,'path':str(archive),'bytes':archive.stat().st_size,'sha256':hashlib.sha256(archive.read_bytes()).hexdigest(),'privacy':'Private original logs, invitations and host records; no payload or working-state trees. Original native exports are preserved inside B.'})
(out/'index.json').write_text(json.dumps({'created_unix_ns':time.time_ns(),'artifacts':items},indent=2)+'\n');print(json.dumps(items,indent=2))
