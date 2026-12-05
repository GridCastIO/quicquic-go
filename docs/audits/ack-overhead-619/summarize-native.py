#!/usr/bin/env python3
"""Issue #619 public-safe native summaries; raw logs and invitations stay private."""
import json,pathlib,re,statistics,subprocess,sys
def trace(directory):
 totals={};cadence={};phases={};pacing=[];controller=[];threshold=[];rttmax=0;probe_entries=0;diagnostic_snapshots=0;stop_counts={"unknown":0,"missing":0};limitation_counts={"none":0,"unknown":0,"missing":0}
 for p in directory.glob('*.json'):
  if p.name.startswith('._'):continue  # Native tar AppleDouble metadata is not trace JSON.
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

def summarize_a(root):
 manifest=json.loads((root/'ab-campaign.json').read_text());rows=[]
 for a in manifest['attempts']:
  if a['venue']!='A':continue
  row={k:a[k] for k in ('id','venue','repeat','controller','ack','probe','trace_enabled','start_epoch','end_epoch','status','verified','published_bytes','receiver_seconds','goodput_mbit','transport_delivery_span_seconds') if k in a}
  directory=root/'attempts'/a['id'];gib=a.get('published_bytes',0)/1024**3
  for role,folder in [('sender','sender'),('receiver','receiver')]:
   receipt=directory/folder/'receipt.json'
   if not receipt.exists():continue
   r=json.loads(receipt.read_text());row[role]={k:r[k] for k in ('elapsed_seconds','exit','cpu_seconds','maxrss_bytes','start_unix_ns','end_unix_ns')}
   row[role]['cpu_seconds_per_gib']=r['cpu_seconds']/gib if gib else None
   if a['trace_enabled']:
    t=trace(directory/folder/'trace');row[role]['trace']=t
    row[role]['ack_only_packets_per_gib']=t.get('ACKOnlyPackets',0)/gib if gib else None
    longest=0
    for trace_path in (directory/folder/'trace').glob('*.json'):
     if trace_path.name.startswith('._'):continue
     bins=json.loads(trace_path.read_text())['Bins'];seconds=sorted(int(sec) for sec,b in bins.items() if b.get('ReceivedDatagramBytes',0)+b.get('ReceivedStreamBytes',0)>10000)
     streak=0;previous=None
     for sec in seconds:
      streak=streak+1 if previous is not None and sec==previous+1 else 1;previous=sec;longest=max(longest,streak)
    row[role]['longest_consecutive_data_bins_seconds']=longest

   sampler=directory/folder/'host-sampler.json'
   if sampler.exists():
    row[role]['host_sampler']=json.loads(sampler.read_text())
    try:
     result=subprocess.check_output([sys.executable,str(pathlib.Path(__file__).with_name('summarize-host.py')),str(directory/folder/'host.plist')],text=True)
     row[role]['host_cores']=json.loads(result)
     h=row[role]['host_cores'];row[role]['host_sample_brackets_child']=h['sample_window_start_latest_unix_ns']<=r['start_unix_ns'] and h['sample_window_end_earliest_unix_ns']>=r['end_unix_ns']
    except subprocess.CalledProcessError:row[role]['host_cores']={'status':'unavailable'}
  rows.append(row)
 return rows

def cells(rows):
 groups={}
 for r in rows:
  if r['status']!='completed' or not r.get('verified') or not r.get('repeat') or not r.get('trace_enabled'):continue
  key=r['venue']+'-'+r['controller']+'-'+('ack16' if r['probe'] or r['ack']=='default' else 'ordinary')
  groups.setdefault(key,[]).append(r)
 result={}
 for key,rs in groups.items():
  c={'n':len(rs)}
  fields={'goodput_mbit':[r['goodput_mbit'] for r in rs]}
  for role in ('sender','receiver'):
   for metric in ('cpu_seconds_per_gib','ack_only_packets_per_gib'):
    fields[role+'_'+metric]=[r[role][metric] for r in rs]
   for metric in ('rtt_event_weighted_mean_ms','rtt_max_ms','LossDeclarations','PTOExpiries'):
    fields[role+'_'+metric]=[r[role]['trace'].get(metric,0) for r in rs]
  for k,v in fields.items():c[k]={'median':statistics.median(v),'min':min(v),'max':max(v)}
  result[key]=c
 return result
if __name__=='__main__':
 rows=summarize_a(pathlib.Path(sys.argv[1]));result={'dataset':{'bytes':17179869184,'sha256':'ded1d5a24a8f7ba84fc14bba73f2523d96a85f06451a19a5b9b00629e6af4c2b'},'rows':rows,'cells':cells(rows),'limitations':['Whole-file goodput and native child CPU cover establishment and publication; transport data span is reported separately.','Trace counts are offered QUIC traffic, not exact physical-wire bytes.','Sent STREAM frame totals include repeat sends; retransmitted STREAM bytes cannot be isolated from the retained counters. Application DATAGRAM repair and duplicate useful-delivery counters are separately unavailable.','BBR phase/pacing are sampled; bandwidth estimate is unavailable.','Host per-core residency is context, not exclusive scheduling evidence.']}
 output=json.dumps(result,indent=2)+'\n'
 if len(sys.argv)>2:pathlib.Path(sys.argv[2]).write_text(output)
 else:print(output)
