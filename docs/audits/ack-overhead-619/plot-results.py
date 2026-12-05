#!/usr/bin/env python3
"""Frozen figures from issue #619 public summaries; no traffic generation."""
import json,pathlib
import matplotlib
matplotlib.use('Agg')
import matplotlib.pyplot as plt
import numpy as np
r=pathlib.Path(__file__).resolve().parent
plt.rcParams.update({'font.size':10,'svg.hashsalt':'ack619','axes.spines.top':False,'axes.spines.right':False})
c=json.loads((r/'results-c.json').read_text())
fig,axes=plt.subplots(1,2,figsize=(10.6,4.2),sharey=True,layout='constrained')
for ax,rtt in zip(axes,(40,600)):
 cells=[c['cells'][f'rtt{rtt}-u{u}-ordinary'] for u in (2,4,10,100)]
 med=[x['goodput_mbit_median'] for x in cells]
 ax.errorbar([2,4,10,100],med,yerr=[[m-x['goodput_mbit_min'] for m,x in zip(med,cells)],[x['goodput_mbit_max']-m for m,x in zip(med,cells)]],color='#2266aa',marker='o',capsize=4,label='Ordinary ACKs')
 p=c['cells'][f'rtt{rtt}-u2-ack16'];m=p['goodput_mbit_median']
 ax.errorbar([2],[m],yerr=[[m-p['goodput_mbit_min']],[p['goodput_mbit_max']-m]],color='#d56a16',marker='D',markersize=7,capsize=5,label='Local threshold 16')
 ax.annotate(f"+{(m/med[0]-1)*100:.1f}% at 2 Mbit/s",(2,m),xytext=(3.1,m+5),color='#a64b08')
 ax.axhline(100,color='#999999',linestyle=':',linewidth=1)
 ax.set(xscale='log',xticks=[2,4,10,100],xticklabels=['2','4','10','100'],ylim=(40,104),title=f'{rtt} ms base RTT',xlabel='Receiver uplink cap (Mbit/s)')
 ax.grid(axis='y',alpha=.18);ax.legend(loc='lower right',frameon=False)
axes[0].set_ylabel('Verified whole-file goodput (Mbit/s)')
fig.suptitle('GridCast: ACK reduction recovers a constrained return path',fontweight='bold')
fig.savefig(r/'uplink-goodput.png',dpi=180,metadata={'Software':'matplotlib; issue #619'})
fig.savefig(r/'uplink-goodput.svg',metadata={'Date':None,'Creator':'matplotlib; issue #619'})
plt.close(fig)
b=json.loads((r/'results-b.json').read_text());fig,axes=plt.subplots(1,2,figsize=(10.6,4.2),layout='constrained')
keys=[('reno',False),('reno',True),('bbrv3',False),('bbrv3',True)]
for ax,role in zip(axes,('sender','receiver')):
 for i,(cc,probe) in enumerate(keys):
  rows=[x for x in b['rows'] if x['controller']==cc and (x['probe'] or x['ack']=='default')==probe];vals=[x[role]['cpu_seconds_per_gib'] for x in rows];color='#d56a16' if probe else '#2266aa'
  ax.scatter(np.linspace(i-.12,i+.12,len(vals)),vals,color=color,s=24,alpha=.8)
  ax.plot([i-.21,i+.21],[np.median(vals)]*2,color=color,linewidth=3)
 ax.set(xticks=range(4),xticklabels=['Reno\nordinary','Reno\nthreshold 16','BBRv3\nordinary','BBRv3\nthreshold 16'],ylabel='Native child CPU seconds / verified GiB',title='Linux sender' if role=='sender' else 'Mac receiver');ax.grid(axis='y',alpha=.18)
fig.suptitle('Current instrumented GridCast on the registered coexistence profile',fontweight='bold')
fig.savefig(r/'coexistence-cpu.png',dpi=180,metadata={'Software':'matplotlib; issue #619'})
fig.savefig(r/'coexistence-cpu.svg',metadata={'Date':None,'Creator':'matplotlib; issue #619'})
