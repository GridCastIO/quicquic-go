#!/usr/bin/env python3
"""Frozen issue #619 summary; raw inputs remain private."""
import json,pathlib,re,statistics,sys
root=pathlib.Path(sys.argv[1]);manifest=json.loads((root/'campaign.json').read_text());rows=[]
def cpu(path):
 text=path.read_text();values={}
 for name,key in [('User time (seconds)','user'),('System time (seconds)','system'),('Maximum resident set size (kbytes)','maxrss_kib')]:
  m=re.search(re.escape(name)+r':\s*([0-9.]+)',text)
  if m:values[key]=float(m[1])
 if 'user' in values and 'system' in values:values['cpu_seconds']=values['user']+values['system']
 return values
def trace(directory):
 totals={};cadence={};phases={};pacing=[];controller=[];threshold=[];rttmax=0;probe_entries=0;diagnostic_snapshots=0;stop_counts={"unknown":0,"missing":0};limitation_counts={"none":0,"unknown":0,"missing":0}
 for p in directory.glob('*.json'):
  d=json.loads(p.read_text());controller.append(d['Controller']);threshold.append(d['ACKThreshold'])
  previous_phase=None
  for sec,b in sorted(d['Bins'].items(),key=lambda item:int(item[0])):
   for k,v in b.items():
    if isinstance(v,int) and k not in ('RTTMaxNS','CWNDMax'):totals[k]=totals.get(k,0)+v
   rttmax=max(rttmax,b.get('RTTMaxNS',0))
   for k,v in b.get('ACKPacketNumberAdvance',{}).items():cadence[k]=cadence.get(k,0)+v
   fields=dict(re.findall(r'(\w+)=([^ ]+)',b.get('BBRDiagnostics','')))
   if b.get('BBRDiagnostics'):
    diagnostic_snapshots+=1
    stop=fields.get('stop','missing');limitation=fields.get('limitation','missing')
    stop_counts[stop]=stop_counts.get(stop,0)+1;limitation_counts[limitation]=limitation_counts.get(limitation,0)+1
   if 'phase' in fields:
    phase=fields['phase'];phases[phase]=phases.get(phase,0)+1
    if phase=='ProbeRTT' and previous_phase!='ProbeRTT':probe_entries+=1
    previous_phase=phase
   if 'pacing' in fields:pacing.append(int(fields['pacing']))
 totals.update(configured_controllers=sorted(set(controller)),configured_thresholds=sorted(set(threshold)),ack_packet_number_advance=cadence,phase_snapshots=phases,observed_probe_rtt_entries=probe_entries,diagnostic_snapshots=diagnostic_snapshots,sampled_stop_counts=stop_counts,sampled_limitation_counts=limitation_counts,sampled_pacing_min_bytes_s=min(pacing) if pacing else None,sampled_pacing_max_bytes_s=max(pacing) if pacing else None,bandwidth_estimate=None,rtt_event_weighted_mean_ms=totals.get('RTTSumNS',0)/totals['RTTSamples']/1e6 if totals.get('RTTSamples') else None,rtt_max_ms=rttmax/1e6)
 return totals
for a in manifest['attempts']:
 row=dict(a);out=root/'runs'/a['id']
 if a['status']!='completed':rows.append(row);continue
 for role in ('sender','receiver'):
  row[role]=cpu(out/(role+'.time'))
  if a.get('trace_enabled'):row[role]['trace']=trace(out/(role+'-trace'))
 queues={}
 for line in (out/'queues.jsonl').read_text().splitlines():
  q=json.loads(line);direction=q['direction'];kind='netem' if direction.endswith('-delay') else 'tbf'
  selected=[x for x in q['qdiscs'] if x['kind']==kind]
  if not selected:continue
  current=selected[0];stat=queues.setdefault(direction,{'first':current,'last':current,'first_ns':q['start_ns'],'last_ns':q['start_ns'],'max_backlog_bytes':0,'max_qlen':0})
  stat['last']=current;stat['last_ns']=q['start_ns'];stat['max_backlog_bytes']=max(stat['max_backlog_bytes'],current.get('backlog',0));stat['max_qlen']=max(stat['max_qlen'],current.get('qlen',0))
 for direction,s in queues.items():
  seconds=(s['last_ns']-s['first_ns'])/1e9
  s['sample_window_seconds']=seconds
  for k in ('bytes','packets','drops'):s[k]=s['last'].get(k,0)-s['first'].get(k,0)
  s['mbit_s']=s['bytes']*8/seconds/1e6 if seconds else None
  if direction in ('forward','reverse'):
   cap=100 if direction=='forward' else a['uplink_mbit'];s['cap_mbit_s']=cap;s['utilization']=s['mbit_s']/cap if seconds else None;s['max_backlog_serialization_ms']=s['max_backlog_bytes']*8/(cap*1e6)*1000
  del s['first'];del s['last']
 row['queues']=queues
 if a.get('trace_enabled') and 'reverse' in queues:
  t=row['receiver']['trace'];q=queues['reverse']
  # Approximate accounted Ethernet+IPv4+UDP bytes. Coalesced handshake
  # packets and the small mismatch in sample endpoints remain limitations.
  ackbytes=t.get('ACKOnlyQUICBytes',0)+42*t.get('ACKOnlyPackets',0)
  row['ack_only_accounted_bytes_estimate']=ackbytes
  offered=t.get('SentQUICBytes',0)+42*t.get('SentPackets',0)
  row['offered_uplink_accounted_bytes_estimate']=offered
  row['offered_ack_only_to_departed_bytes_ratio']=ackbytes/q['bytes'] if q['bytes'] else None
  other=offered-ackbytes
  bounds=[max(0,(q['bytes']-other)/q['bytes']),min(1,ackbytes/q['bytes'])] if q['bytes'] else None
  row['departed_minus_offered_accounted_bytes']=q['bytes']-offered
  # Do not publish an inverted interval when header/coalescing/sample
  # endpoint accounting differs by more than the apparent loss budget.
  row['departed_ack_only_fraction_bounds_approx']=bounds if bounds and bounds[0]<=bounds[1] else None
  row['departed_ack_only_bounds_status']='approximate' if row['departed_ack_only_fraction_bounds_approx'] else 'unavailable: accounting/sample endpoints do not support an interval'
 rows.append(row)
groups={}
for row in rows:
 if not row.get('analysis_eligible') or row['status']!='completed' or row['repeat']==0:continue
 key=f"rtt{row['rtt_ms']}-u{row['uplink_mbit']}-"+('ack16' if row['probe'] else 'ordinary')
 groups.setdefault(key,[]).append(row)
summary={}
for key,rs in groups.items():
 summary[key]={'n':len(rs),'goodput_mbit_median':statistics.median(r['goodput_mbit'] for r in rs),'goodput_mbit_min':min(r['goodput_mbit'] for r in rs),'goodput_mbit_max':max(r['goodput_mbit'] for r in rs)}
 for role in ('sender','receiver'):
  summary[key][role+'_cpu_seconds_per_gib_median']=statistics.median(r[role]['cpu_seconds'] for r in rs)
  summary[key][role+'_ack_only_packets_per_gib_median']=statistics.median(r[role].get('trace',{}).get('ACKOnlyPackets',0) for r in rs)
result={'manifest':manifest,'rows':rows,'cells':summary,'limitations':['CPU timings have centisecond resolution from native time; wall time includes startup/publication.','Trace packet counts are offered before bottleneck drops; qdisc byte counts are departed. Approximate departed ACK-only bounds treat all estimated offered non-ACK-only bytes as potential departures for the lower bound and cap ACK-only departures at estimated offered ACK-only bytes for the upper bound. Header/coalescing/ARP/sample-endpoint differences prevent exact wire attribution.','RTT means are weighted by qlog metric events, not independent RTT samples.','One-second phase snapshots can miss short ProbeRTT episodes; bandwidth estimates are not exposed.','DATAGRAM/stream frame bytes are transport observations, not unique application delivery or exact repair/duplicate counts. Sent STREAM frame totals include repeat sends; retransmitted STREAM bytes cannot be isolated from the retained counters.']}
output=json.dumps(result,indent=2)+'\n'
if len(sys.argv)>2:pathlib.Path(sys.argv[2]).write_text(output)
else:print(output)
