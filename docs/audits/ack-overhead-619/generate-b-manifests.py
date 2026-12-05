#!/usr/bin/env python3
"""Frozen issue #619 finite-manifest generator; creates no workload or live fixture."""
import argparse,json,pathlib
p=argparse.ArgumentParser();p.add_argument('--settings',required=True);p.add_argument('--output',required=True);a=p.parse_args()
r=pathlib.Path(__file__).resolve().parent;s=json.loads(pathlib.Path(a.settings).read_text());output=pathlib.Path(a.output);output.mkdir(exist_ok=False)
base=json.loads((r/'physical-manifest-template.json').read_text());root=pathlib.Path(s['mac_root']);linux=s['linux_root'];slots=[]
arms=[('reno','default',False),('reno','conservative',False),('bbrv3','conservative',False),('bbrv3','conservative',True)]
for repeat in range(1,6):
 for cc,ack,probe in arms[(repeat-1)%4:]+arms[:(repeat-1)%4]:
  ident=f'B-{len(slots)+1:02d}-r{repeat}-{cc}-'+('ack16' if probe or ack=='default' else 'ordinary');m=json.loads(json.dumps(base));m['attempt_id']=ident;m['topology'].update(router_ip=s['router_ip'],seed=972000+repeat,allocation_reference=s['allocation_reference'])
  l=linux+'/attempts/'+ident;d=root/'attempts'/ident
  e=m['commands']['gridcast'];e['argv']=[linux+'/bin/gridcast-probe-v2-linux','send',s['payload_path'],'--listen=55030','--interface=data','--state-dir='+l+'/sender-state','--timeout=10m','--quic-controller='+cc,'--quic-ack='+ack];e['sha256']=s['linux_binary_sha256'];e['ack619']={'trace_dir':l+'/trace','probe':probe}
  e=m['mac_commands']['gridcast'];e['argv']=[str(root/'bin/gridcast-probe-v2-darwin'),'receive','@invitation@','--direct=10.204.1.2:55030','--interface=en8','--state-dir='+str(d/'receiver-state'),'--destination='+str(d/'published'),'--timeout=10m','--quic-controller='+cc,'--quic-ack='+ack];e['sha256']=s['mac_binary_sha256'];e['ack619']={'trace_dir':str(d/'trace'),'probe':probe}
  m['commands']['router']['argv'][-1]=l+'/router.json'
  for group,prefix in [('commands',linux),('mac_commands',str(root))]:
   e=m[group]['competitor']
   for idx,arg in enumerate(e['argv']):
    if arg.endswith('/campaign.pem'):e['argv'][idx]=prefix+'/credentials/campaign.pem'
    elif arg.endswith('/campaign-key.pem'):e['argv'][idx]=prefix+'/credentials/campaign-key.pem'
    elif idx==len(e['argv'])-1:e['argv'][idx]=(l if group=='commands' else str(d))+'/competitor.json'
   for item in e['inputs']:
    if item['path'].endswith('/campaign.pem'):item.update(path=prefix+'/credentials/campaign.pem',sha256=s['cert_sha256'])
    elif item['path'].endswith('/campaign-key.pem'):item.update(path=prefix+'/credentials/campaign-key.pem',sha256=s['key_sha256'])
  (output/(ident+'.json')).write_text(json.dumps(m,indent=2)+'\n')
  slots.append({'id':ident,'venue':'B','repeat':repeat,'controller':cc,'ack':ack,'probe':probe,'file_bytes':2147483648,'fixture_command':['task','wiremux-impairment:physical-session','MANIFEST='+str(root/'registration'/(ident+'.json')),'READY='+str(d/'fixture-ready.json'),'STOP='+str(d/'fixture-stop')]})
(output/'slots.json').write_text(json.dumps(slots,indent=2)+'\n');print('generated',len(slots),'finite slots')
