#!/usr/bin/env python3
"""Describe existing receiver DATAGRAM-bin variation; no retrospective pass cutoff."""
import json,pathlib,statistics,sys
root=pathlib.Path(sys.argv[1]);ledger=json.loads((root/'ab-campaign.json').read_text());rows=[]
for a in ledger['attempts']:
 if a['venue']!='A' or a['repeat']==0:continue
 traces=[json.loads(p.read_text()) for p in (root/'attempts'/a['id']/'receiver/trace').glob('*.json') if not p.name.startswith('._')]
 trace=max(traces,key=lambda t:sum(b.get('ReceivedDatagramBytes',0) for b in t['Bins'].values()));bins={int(k):v.get('ReceivedDatagramBytes',0)*8/1e6 for k,v in trace['Bins'].items()};active=[k for k,v in bins.items() if v>0];windows=[]
 for start in range(min(active)+1,max(active)-29):
  values=[bins.get(k,0) for k in range(start,start+30)];mean=statistics.mean(values)
  if mean>0:windows.append({'start_second':start,'seconds':30,'mean_mbit_s':mean,'min_mbit_s':min(values),'max_mbit_s':max(values),'coefficient_of_variation':statistics.pstdev(values)/mean})
 best=min(windows,key=lambda w:w['coefficient_of_variation']);rows.append({'id':a['id'],'least_variable_30_second_window':best,'steady_useful_delivery':'unverified: activity and DATAGRAM frame bytes do not certify a steady unique useful-delivery rate'})
pathlib.Path(sys.argv[2]).write_text(json.dumps({'rows':rows,'method':'Contiguous 30-second windows of received DATAGRAM frame payload bins, excluding the first/last active bin; report minimum population CV. No acceptance cutoff is introduced. Encoded/frame payload is not verified unique useful bytes.'},indent=2)+'\n')
