#!/usr/bin/env python3
"""Finite issue #619 data audit; authoritative JSON/Markdown parsers own syntax."""
import ast,hashlib,json,pathlib,urllib.parse
from markdown_it import MarkdownIt
r=pathlib.Path(__file__).resolve().parent
c=json.loads((r/'results-c.json').read_text());a=json.loads((r/'results-a.json').read_text());b=json.loads((r/'results-b.json').read_text())
cm=[x for x in c['rows'] if x.get('analysis_eligible') and x.get('repeat',0)>0];am=[x for x in a['rows'] if x.get('repeat',0)>0];bm=b['rows']
assert (len(cm),len(am),len(bm))==(50,20,20)
assert all(v['n']==5 for d in (c,a,b) for v in d['cells'].values())
assert all(x.get('verified') and x['status']=='completed' for x in cm+am+bm)
assert all(x['cleanup_complete'] for x in cm)
for x in cm:
 for role in ('sender','receiver'):
  t=x[role]['trace'];assert t['configured_controllers']==['bbrv3'] and t['configured_thresholds']==[16 if x['probe'] else 0]
assert all(q['drops']==0 for x in cm for k,q in x['queues'].items() if k.endswith('-delay'))
for x in am+bm:
 threshold=16 if x['probe'] or x['ack']=='default' else 0
 for role in ('sender','receiver'):
  assert x[role]['exit']==0;t=x[role]['trace'];assert t['configured_controllers']==[x['controller']] and t['configured_thresholds']==[threshold]
 assert x['receiver']['host_sampler']['joined'] and x['receiver']['host_sampler']['exit']==0 and x['receiver']['host_sample_brackets_child']
assert min(x['receiver']['longest_consecutive_data_bins_seconds'] for x in am)>=30
assert all(x['analysis_eligible'] and x['fixed_window']['status']=='reconciled' and x['custody_released'] and x['linux_attempt_copy_verified'] for x in bm)
assert sum(x['published_bytes'] for x in cm+am+bm)==410*1024**3
assert len(c['manifest']['attempts'])==57
parsed=[]
for p in r.glob('*.py'):ast.parse(p.read_text(),filename=str(p));parsed.append(p.name)
for p in r.glob('*.json'):json.loads(p.read_text())
parser=MarkdownIt('commonmark');links=[]
def walk(tokens,source):
 for token in tokens:
  if token.type in ('link_open','image'):
   href=token.attrGet('href' if token.type=='link_open' else 'src');u=urllib.parse.urlsplit(href)
   if not u.scheme and not u.netloc and u.path:
    p=(source.parent/urllib.parse.unquote(u.path)).resolve();assert p.exists() or p==r/'validation.json',(source.name,href);links.append({'source':source.name,'target':href})
  if token.children:walk(token.children,source)
for p in r.glob('*.md'):walk(parser.parse(p.read_text()),p)
receipt={'main_counts':{'C':50,'A':20,'B':20},'main_verified_bytes':410*1024**3,'main_cells':{'C':10,'A':4,'B':4},'repetitions_each':5,'charged':{'C':57,'AB':41,'whole':98},'excluded_C':6,'eligible_untraced_controls':2,'all_main_verified':True,'all_trace_declarations_match_registered_arms':True,'all_C_delay_storage_drops_zero':True,'all_native_application_exits_zero':True,'all_native_receiver_samplers_joined_and_bracket_child':True,'all_B_windows_reconciled':True,'all_B_custodies_released':True,'A_steady_useful_delivery':'unverified; receiver activity duration is not rate stability','minimum_A_receiver_activity_bins':min(x['receiver']['longest_consecutive_data_bins_seconds'] for x in am),'python_AST_parsed':parsed,'relative_file_links_resolved':len(links),'patch_reproduction':'patch-reproduction-check.json','native_private_restore':'artifact-index.json','qualification':'Example-level measurement only; missing bandwidth estimates, isolated retransmitted STREAM bytes, exact repair/duplicate counters and untraced production CPU attribution remain unavailable.'}
(r/'validation.json').write_text(json.dumps(receipt,indent=2)+'\n');assert all((r/item['source']).parent.joinpath(urllib.parse.unquote(urllib.parse.urlsplit(item['target']).path)).exists() for item in links);print(json.dumps({k:v for k,v in receipt.items() if k!='python_AST_parsed'},indent=2))
