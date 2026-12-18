"""US-054: reproducible MISP-only versus registry journey on operator-supplied HTTPS lab.

Writes sanitized timings, never tokens, event contents, endpoint URLs or passwords.
Creates synthetic events in the configured lab; no deletion is performed.
"""
import argparse
from datetime import date
import json
import math
from pathlib import Path
import statistics
import subprocess
import time
import uuid
import httpx


def summarize(rows):
    result={}
    for mode in ('misp','registry'):
        entries=[r for r in rows if r['mode']==mode]
        metrics={}
        for name in ('prepare_ms','confirm_ms','receive_ms','import_ms','total_ms'):
            values=sorted(r[name] for r in entries if r['success'] and name in r)
            metrics[name]={'median':statistics.median(values),'p95':values[math.ceil(.95*len(values))-1]} if values else None
        result[mode]={'attempts':len(entries),'failures':sum(not r['success'] for r in entries),'metrics':metrics}
    return result


class Lab:
    def __init__(self,config,client):
        self.config,self.client=config,client

    def request(self,role,method,path,body=None,*,misp=False,operation=None):
        c=self.config[role]
        url=c['misp_url'] if misp else c['url']
        if not url.startswith('https://'): raise ValueError('HTTPS required')
        headers={}
        if misp: headers['Authorization']=Path(c['misp_key_file']).read_text().strip()
        if operation: headers['Idempotency-Key']=operation
        response=self.client.request(method,url.rstrip('/')+path,json=body,headers=headers)
        response.raise_for_status()
        data=response.json()
        if misp and method=='POST' and path=='/events/add':
            if data.get('Event',{}).get('uuid') != body['Event']['uuid']:
                raise RuntimeError('MISP creation not confirmed')
        return data

    def login(self):
        for role in ('a','b'):
            c=self.config[role]
            self.request(role,'POST','/api/v1/auth/login',{'username':c['username'],
                'password':Path(c['password_file']).read_text().rstrip('\r\n')})

    def event(self,index,mode):
        started=time.perf_counter();phase=started
        row={'index':index,'mode':mode,'success':False}
        try:
            event_id,attribute_id=str(uuid.uuid4()),str(uuid.uuid4())
            event={'Event':{'uuid':event_id,'info':'Synthetic benchmark '+event_id,'date':date.today().isoformat(),
                'distribution':'1','analysis':'0','threat_level_id':'4','published':False,
                'Tag':[{'name':'tlp:amber'}],'Attribute':[{'uuid':attribute_id,'type':'domain','category':'Network activity',
                    'value':f'bench-{event_id}.example.org','to_ids':False,'distribution':'5'}]}}
            row['input_bytes']=len(json.dumps(event,separators=(',',':')).encode())
            self.request('a','POST','/events/add',event,misp=True)
            if mode=='misp':
                row['prepare_ms']=(time.perf_counter()-phase)*1000;phase=time.perf_counter()
                # No register or asymmetric wrapping in the baseline; preserve identical synthetic data.
                local_event=json.loads(json.dumps(event))
                local_event['Event']['distribution']='0'
                self.request('b','POST','/events/add',local_event,misp=True)
                row['import_ms']=(time.perf_counter()-phase)*1000
            else:
                draft=self.request('a','POST','/api/v1/sharing/drafts',{'source_event_uuid':event_id,
                    'selected_attribute_uuids':[attribute_id],'include_tags':True,'include_attack':False,
                    'recipients':[self.config['b']['org_id']]},operation=str(uuid.uuid4()))
                row['prepare_ms']=(time.perf_counter()-phase)*1000;phase=time.perf_counter()
                draft_path='/api/v1/sharing/drafts/'+draft['draft_id']
                task=self.request('a','POST',draft_path+'/publish',operation=str(uuid.uuid4()))
                deadline=time.monotonic()+self.config.get('timeout_s',120)
                while task['state']!='available':
                    if task['state']=='failed' or time.monotonic()>deadline: raise RuntimeError('publication incomplete')
                    time.sleep(.2);task=self.request('a','GET',draft_path)
                row['confirm_ms']=(time.perf_counter()-phase)*1000;phase=time.perf_counter()
                reception=self.request('b','POST','/api/v1/sharing/receptions',
                    {'publication_id':task['publication_id'],'version':task['version']},operation=str(uuid.uuid4()))
                reception_path='/api/v1/sharing/receptions/'+reception['import_id']
                deadline=time.monotonic()+self.config.get('timeout_s',120)
                while reception['state'] not in ('verified','imported'):
                    if reception['state']=='rejected' or time.monotonic()>deadline: raise RuntimeError('reception incomplete')
                    time.sleep(.2);reception=self.request('b','POST',reception_path+'/retry')
                if not reception.get('verification',{}).get('match'): raise RuntimeError('verification missing')
                row['receive_ms']=(time.perf_counter()-phase)*1000;phase=time.perf_counter()
                imported=self.request('b','POST',reception_path+'/import',operation=str(uuid.uuid4()))
                if imported['state']!='imported': raise RuntimeError('import incomplete')
                row['import_ms']=(time.perf_counter()-phase)*1000
            row['success']=True
        except Exception as error:
            row['error_type']=type(error).__name__
        row['total_ms']=(time.perf_counter()-started)*1000
        return row


def resources(containers):
    if not containers:return {'measured':False,'reason':'No container sample configured'}
    # Names stay in private configuration; exported records use public role labels only.
    records=[]
    for label,name in containers.items():
        try:
            raw=subprocess.check_output(['docker','stats','--no-stream','--format','{{json .}}',name],text=True,timeout=15)
            data=json.loads(raw)
            records.append({'label':label,'cpu_percent':data['CPUPerc'],'memory_usage':data['MemUsage']})
        except Exception as error:records.append({'label':label,'error_type':type(error).__name__})
    return {'measured':all('cpu_percent' in r for r in records),'kind':'instantaneous Docker samples, not peaks','samples':records}


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--config',type=Path,required=True)
    p.add_argument('--output',type=Path,required=True)
    p.add_argument('--volumes',default='10,100,1000')
    p.add_argument('--repeats',type=int,default=3)
    args=p.parse_args()
    if args.output.exists():p.error('Output already exists')
    volumes=[int(x) for x in args.volumes.split(',')]
    if args.repeats<2 or any(x<1 or x>1000 for x in volumes):p.error('At least two repetitions, volumes 1..1000')
    config=json.loads(args.config.read_text(encoding='utf-8'))
    revision=subprocess.check_output(['git','rev-parse','HEAD'],text=True).strip()
    result={'story':'US-054','revision':revision,'topology':config['public_topology'],
            'protocol':{'volumes':volumes,'repeats':args.repeats,'p95':'nearest rank','warmup':'login excluded; no event warmup',
                        'equivalence':'MISP baseline omits registry, selective encryption and shared proofs; UUIDs differ per run',
                        'order':'alternating MISP/registry between repetitions; sequential events; no production throughput claim'},'batches':[]}
    args.output.parent.mkdir(parents=True,exist_ok=True)
    # Fix and persist the protocol before login or the first measured event.
    args.output.write_text(json.dumps(result,indent=2)+'\n',encoding='utf-8')
    with httpx.Client(verify=config['ca_file'],trust_env=False,follow_redirects=False,timeout=30) as client:
        lab=Lab(config,client);lab.login()
        for count in volumes:
            for repeat in range(args.repeats):
                rows=[]
                resource_samples={}
                for mode in (('misp','registry') if repeat%2==0 else ('registry','misp')):
                    rows.extend(lab.event(i,mode) for i in range(count))
                    resource_samples[mode]=resources(config.get('monitor_containers',{}))
                result['batches'].append({'volume':count,'repeat':repeat,'rows':rows,'summary':summarize(rows),
                    'resources_by_mode':resource_samples})
                args.output.write_text(json.dumps(result,indent=2)+'\n',encoding='utf-8')
                print(f'volume={count} repeat={repeat} failures={sum(not r["success"] for r in rows)}',flush=True)
    return 1 if any(not r['success'] for batch in result['batches'] for r in batch['rows']) else 0


if __name__=='__main__':
    try:raise SystemExit(main())
    except Exception as error:
        print('Benchmark stopped: '+type(error).__name__+'; inspect private lab configuration. No successful result claimed.')
        raise SystemExit(1)
