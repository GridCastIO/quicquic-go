#!/usr/bin/env python3
"""Issue #619 B receipts, offered traffic and public-safe fixed-window observations."""
import argparse,hashlib,importlib.util,json,math,pathlib,statistics,subprocess,sys
source=pathlib.Path(__file__).resolve().parent
spec=importlib.util.spec_from_file_location('ack619_native',source/'summarize-native.py');native=importlib.util.module_from_spec(spec);spec.loader.exec_module(native)
parser=argparse.ArgumentParser();parser.add_argument('output',nargs='?');parser.add_argument('--root',type=pathlib.Path,default=pathlib.Path('/Users/OPERATOR/ack619-ab-20261205'));parser.add_argument('--budget',type=pathlib.Path,default=pathlib.Path('/Volumes/data/experiments/ack-overhead-619/ab/ab-campaign.json'));args=parser.parse_args();root=args.root;budget=json.loads(args.budget.read_text());rows=[]
for a in budget['attempts']:
 if a['venue']!='B':continue
 row={k:a[k] for k in ('id','venue','repeat','controller','ack','probe','start_epoch','end_epoch','status') if k in a};row['trace_enabled']=True;d=root/'attempts'/a['id']
 if a['status']!='completed':rows.append(row);continue
 summary=json.loads((d/'summary.json').read_text());linux=json.loads((d/'linux-archive/gridcast-process.json').read_text());mac=json.loads((d/'mac-archive/processes/complete.json').read_text());receiver=mac['children']['gridcast'];payloads=summary['published'];gib=sum(p['bytes'] for p in payloads)/1024**3
 row.update(verified=len(payloads)==1 and payloads[0]['bytes']==2147483648 and payloads[0]['sha256']=='f7e1e6df828ac172ecdfa61bb80c36ebcfd729ba9022bb6a194b37421e09b0b8' and linux['exit']==receiver['exit']==0 and mac['all_children_joined'],published_bytes=int(gib*1024**3),receiver_seconds=receiver['elapsed_seconds'],goodput_mbit=gib*1024**3*8/receiver['elapsed_seconds']/1e6,custody_released=summary['custody_released'],linux_attempt_copy_verified=summary['linux_attempt_copy_verified'])
 for role,receipt,trace_dir in [('sender',linux,d/'linux-attempt/trace'),('receiver',receiver,d/'trace')]:
  r={k:receipt[k] for k in ('elapsed_seconds','exit','cpu_seconds','start_unix_ns','end_unix_ns')};r['maxrss_bytes']=receipt['maxrss_kib']*1024 if role=='sender' else receipt['maxrss_bytes'];r['cpu_seconds_per_gib']=receipt['cpu_seconds']/gib;r['trace']=native.trace(trace_dir);r['ack_only_packets_per_gib']=r['trace'].get('ACKOnlyPackets',0)/gib;row[role]=r
 rec=d/'reconciliation.json'
 if not rec.exists():
  result=subprocess.run([sys.executable,str(source/'gridcast-receipt-checker.py.txt'),'--sender',str(d/'linux-attempt/competitor.json'),'--receiver',str(d/'competitor.json'),'--router',str(d/'linux-attempt/router.json'),'--application',str(d/'linux-archive/gridcast-process.json')],capture_output=True,text=True);rec.write_text(result.stdout);(d/'reconciliation.stderr').write_text(result.stderr)
 validation=json.loads(rec.read_text());row['fixed_window']=validation;row['analysis_eligible']=row['verified'] and validation['status']=='reconciled'
 row['competitor_useful_mbit_s']=validation['useful_bytes']*8/60/1e6;latencies=sorted(validation['control_latency_ns']);row['competitor_control_p95_ms']=latencies[math.ceil(len(latencies)*.95)-1]/1e6 if latencies else None
 sampler=json.loads((d/'host-sampler.json').read_text());row['receiver']['host_sampler']=sampler
 result=subprocess.run([sys.executable,str(source/'summarize-host.py'),str(d/'host.plist')],capture_output=True,text=True)
 if result.returncode:row['receiver']['host_cores']={'status':'unavailable','error':'native plist summary failed'}
 else:
  h=json.loads(result.stdout);row['receiver']['host_cores']=h;row['receiver']['host_sample_brackets_child']=h['sample_window_start_latest_unix_ns']<=receiver['start_unix_ns'] and h['sample_window_end_earliest_unix_ns']>=receiver['end_unix_ns']
 router=json.loads((d/'linux-attempt/router.json').read_text());row['router']={k:router[k] for k in ('PacketVersion','Source','GoVersion','Profiled','ClockError')};row['router']['observations']=[]
 for o in router['Observations']:
  v={k:o[k] for k in ('Direction','Error','ReadPackets','NonCanonical','SocketDrops','SendErrors','CancellationDiscards','MissingTimestamps','MaxIngressLagNS','MaxEgressLagNS','Stats','FocalPackets','CompetitorPackets')}
  samples=[s for s in o['Samples'] if validation['measured_start_unix_ns']<=s['UnixNS']<=validation['measured_end_unix_ns']]
  if len(samples)>1:
   first,last=samples[0],samples[-1];seconds=(last['UnixNS']-first['UnixNS'])/1e9;v['shared_measurement_subwindow']={'start_unix_ns':first['UnixNS'],'end_unix_ns':last['UnixNS'],'seconds':seconds,'delivered_ip_bytes':last['Stats']['DeliveredBytes']-first['Stats']['DeliveredBytes'],'service_drops':last['Stats']['Overflow']-first['Stats']['Overflow']};v['shared_measurement_subwindow']['delivered_ip_mbit_s']=v['shared_measurement_subwindow']['delivered_ip_bytes']*8/seconds/1e6
  row['router']['observations'].append(v)
 expected_threshold=16 if a['probe'] or a['ack']=='default' else 0
 row['trace_configuration_consistent']=all(row[role]['trace']['configured_controllers']==[a['controller']] and row[role]['trace']['configured_thresholds']==[expected_threshold] for role in ('sender','receiver'));row['analysis_eligible'] &= row['trace_configuration_consistent'];rows.append(row)
result={'rows':rows,'cells':native.cells([r for r in rows if r.get('analysis_eligible')]),'checker_sha256':hashlib.sha256((source/'gridcast-receipt-checker.py.txt').read_bytes()).hexdigest(),'limitations':['CPU and useful whole-file goodput cover the whole focal command; the competitor is backlogged during its fixed 60-second warmup plus 60-second measurement window, not necessarily the entire file.','Router service counters are shared model IP-byte accounting, not focal-only physical-wire traffic. Whole-lifetime queue counters are separate from the explicitly clipped subwindow.','Offered ACK-only/piggyback/frame counters are qlog observations; exact application repair and duplicate-useful-delivery counters are unavailable. Sent STREAM frame totals include repeat sends; retransmitted STREAM bytes cannot be isolated from the retained counters.','Nearest-rank ceil(0.95*N) defines reported competitor control p95. Peer clock uncertainty and fixed-window reconciliation are retained.','The current build, instrumentation and dependencies differ from the historical GridCast CPU observation #1719; current factorial contrasts cannot uniquely attribute that historical difference.']}
output=json.dumps(result,indent=2)+'\n'
if args.output:pathlib.Path(args.output).write_text(output)
else:print(output)
