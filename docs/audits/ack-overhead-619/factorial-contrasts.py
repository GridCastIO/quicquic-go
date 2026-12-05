#!/usr/bin/env python3
"""Descriptive current-build policy contrasts, never historical causal attribution."""
import json,pathlib,statistics,sys
result={'venues':{},'historical_1719_attribution':'unattributed','limitations':['Contrasts include the complete instrumented application commands and induced timing/recovery effects, not isolated controller functions.','Both peers change controller and local ACK policy together as registered. One-ended feedback effects are not separately identified.','Means, medians and repeat ranges are descriptive; ranges are not confidence intervals. Observer and host-state costs are not corrected.','Current sources/dependencies differ from the historical receipts; no fraction of the old 1.502/1.540 CPU ratios is assigned.']}
def stats(values):return {'n':len(values),'mean':statistics.mean(values),'median':statistics.median(values),'min':min(values),'max':max(values)}
for filename in sys.argv[1:-1]:
 data=json.loads(pathlib.Path(filename).read_text());rows=[r for r in data['rows'] if r.get('verified') and r['status']=='completed' and r.get('repeat',0)>0 and r.get('trace_enabled') and r.get('analysis_eligible',True)]
 if not rows:continue
 venue=rows[0]['venue'];groups={}
 for r in rows:groups.setdefault(r['repeat'],{})[(r['controller'],'ack16' if r['probe'] or r['ack']=='default' else 'ordinary')]=r
 complete=[v for v in groups.values() if len(v)==4];entry={'complete_repeats':len(complete),'peers':{}}
 for role in ('sender','receiver'):
  contrasts={k:[] for k in ('ordinary_minus_ack16_under_reno','ordinary_minus_ack16_under_bbrv3','bbrv3_minus_reno_under_ordinary','bbrv3_minus_reno_under_ack16','controller_by_ack_interaction','deployment_bbr_ordinary_minus_reno_ack16','averaged_controller_contrast','averaged_ack_contrast','deployment_cpu_ratio')}
  for g in complete:
   ra=g[('reno','ack16')][role]['cpu_seconds_per_gib'];ro=g[('reno','ordinary')][role]['cpu_seconds_per_gib'];ba=g[('bbrv3','ack16')][role]['cpu_seconds_per_gib'];bo=g[('bbrv3','ordinary')][role]['cpu_seconds_per_gib']
   values={'ordinary_minus_ack16_under_reno':ro-ra,'ordinary_minus_ack16_under_bbrv3':bo-ba,'bbrv3_minus_reno_under_ordinary':bo-ro,'bbrv3_minus_reno_under_ack16':ba-ra,'controller_by_ack_interaction':(bo-ba)-(ro-ra),'deployment_bbr_ordinary_minus_reno_ack16':bo-ra,'averaged_controller_contrast':((bo-ro)+(ba-ra))/2,'averaged_ack_contrast':((bo-ba)+(ro-ra))/2,'deployment_cpu_ratio':bo/ra}
   assert abs(values['averaged_controller_contrast']+values['averaged_ack_contrast']-values['deployment_bbr_ordinary_minus_reno_ack16'])<1e-9
   for k,v in values.items():contrasts[k].append(v)
  entry['peers'][role]={k:stats(v) for k,v in contrasts.items() if v}
 result['venues'][venue]=entry
pathlib.Path(sys.argv[-1]).write_text(json.dumps(result,indent=2)+'\n')
