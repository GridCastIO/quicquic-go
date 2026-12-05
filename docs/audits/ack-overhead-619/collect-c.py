#!/usr/bin/env python3
"""Copy completed issue #619 metadata privately, excluding payload/state trees."""
import datetime,hashlib,json,os,pathlib,subprocess,tarfile,sys
os.umask(0o077)
base=pathlib.Path('/Volumes/data/experiments/ack-overhead-619/snapshots');base.mkdir(exist_ok=True)
name=datetime.datetime.now(datetime.timezone.utc).strftime('%Y%m%dT%H%M%SZ');archive=base/(name+'.tar.gz');out=base/name
remote="""import io,json,pathlib,sys,tarfile,time
root=pathlib.Path('/var/tmp/ack619-20261205-0612');d=json.loads((root/'campaign.json').read_text())
with tarfile.open(fileobj=sys.stdout.buffer,mode='w|gz') as t:
 data=(json.dumps(d,indent=2)+'\\n').encode();info=tarfile.TarInfo('campaign.json');info.size=len(data);info.mode=0o600;t.addfile(info,io.BytesIO(data))
 for a in d['attempts']:
  if not a.get('cleanup_complete'):continue
  p=root/'runs'/a['id']
  for f in sorted(p.glob('*')):
   if f.is_file() and not f.is_symlink():t.add(f,arcname=str(f.relative_to(root)),recursive=False)
   elif f.is_dir() and f.name.endswith('-trace'):
    for q in f.glob('*.json'):
     if q.is_file() and not q.is_symlink():t.add(q,arcname=str(q.relative_to(root)),recursive=False)
"""
with archive.open('wb') as f:subprocess.run(['ssh','-o','BatchMode=yes','linux-host','python3','-'],input=remote.encode(),stdout=f,check=True)
with tarfile.open(archive) as t:t.extractall(out,filter='data')
manifest=json.loads((out/'campaign.json').read_text());print(json.dumps({'snapshot':str(out),'archive':str(archive),'sha256':hashlib.sha256(archive.read_bytes()).hexdigest(),'charged_attempts':len(manifest['attempts'])}))
(base/'latest.txt').write_text(str(out)+'\n')
