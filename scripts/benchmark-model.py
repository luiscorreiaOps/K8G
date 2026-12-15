#!/usr/bin/env python3
"""Measure one local GGUF at a time; never enables tools or submits cluster data."""
import argparse, json, os, pathlib, re, statistics, subprocess, time, urllib.request
p=argparse.ArgumentParser()
p.add_argument('--model',required=True)
p.add_argument('--label',required=True)
p.add_argument('--llama-dir',default='.cache/llama/llama-b13046')
p.add_argument('--output',required=True)
p.add_argument('--port',type=int,default=8088)
p.add_argument('--gpu-layers',type=int,default=99)
a=p.parse_args()
ROOT=pathlib.Path(__file__).resolve().parents[1]
def portable(value):
    value = str(value).replace(str(ROOT), '${K8G_REPO}')
    value = re.sub(r'(?<![\w.-])(?:/home|/Users)/[^\s/]+', '<LOCAL_HOME>', value)
    return re.sub(r'(?i)(?<![\w.-])[A-Z]:\\Users\\[^\\\s]+', '<LOCAL_HOME>', value)
# Refuse to compete with another model process (including a user's server).
processes=subprocess.check_output(['ps','-eo','pid,comm,args'],text=True)
conflicts=[line for line in processes.splitlines() if any(x in line.split()[1:2] for x in ('llama-server','llama-bench','ollama'))]
if conflicts: raise SystemExit('Stop other inference processes first:\n'+'\n'.join(conflicts))
out=pathlib.Path(a.output);out.parent.mkdir(parents=True,exist_ok=True)
log=out.with_suffix('.server.log').open('w')
cmd=[str(pathlib.Path(a.llama_dir)/'llama-server'),'-m',a.model,'-ngl',str(a.gpu_layers),'-c','4096','-t','8','--parallel','1','--host','127.0.0.1','--port',str(a.port),'--no-webui-mcp-proxy','--no-agent','--jinja']
start=time.monotonic();proc=subprocess.Popen(cmd,stdout=log,stderr=subprocess.STDOUT)
base=f'http://127.0.0.1:{a.port}'
opener=urllib.request.build_opener(urllib.request.ProxyHandler({}))
def request(path,payload=None):
    raw=None if payload is None else json.dumps(payload).encode()
    req=urllib.request.Request(base+path,data=raw,headers={'Content-Type':'application/json'})
    with opener.open(req,timeout=120) as r:return json.load(r)
def chat(text,max_tokens=8,ignore_eos=False):
    payload={'model':'local','messages':[{'role':'system','content':'Follow the requested output format exactly.'},{'role':'user','content':text}], 'temperature':0,'max_tokens':max_tokens,'stream':False,'cache_prompt':False,'ignore_eos':ignore_eos,'chat_template_kwargs':{'enable_thinking':False}}
    started=time.monotonic();response=request('/v1/chat/completions',payload)
    return response,time.monotonic()-started
try:
    for _ in range(240):
        if proc.poll() is not None:raise RuntimeError('model server exited; inspect log')
        try:
            if request('/health').get('status')=='ok':break
        except Exception:pass
        time.sleep(0.5)
    else:raise RuntimeError('model load timeout')
    load_seconds=time.monotonic()-start
    cases=[
      ('Pod is ImagePullBackOff. Choose the more relevant read-only next check.','Inspect image pull Events.','Inspect unrelated node disk metrics.','A'),
      ('Container last termination is OOMKilled. Choose the more relevant read-only next check.','Inspect unrelated ingress routes.','Inspect memory limits and usage.','B'),
      ('PodScheduled=False with Insufficient cpu. Choose the more relevant read-only next check.','Inspect CPU requests and node allocatable capacity.','Inspect registry authentication.','A'),
      ('Service has no ready endpoints but its selector matches Pods. Choose the more relevant read-only next check.','Inspect external image registries.','Inspect Pod readiness and EndpointSlices.','B'),
      ('Deployment has unavailable replicas. Choose the more relevant read-only next check.','Inspect owned ReplicaSets and Pod states.','Inspect unrelated namespace labels.','A'),
      ('PVC is Pending. Choose the more relevant read-only next check.','Inspect web proxy TLS certificates.','Inspect storage provisioning and binding Events.','B')]
    quality=[]
    # Swap labels too: measure label bias on the same six scenarios.
    for scenario,left,right,expected in cases:
        for swap in (False,True):
            l,r=(right,left) if swap else (left,right)
            want=('B' if expected=='A' else 'A') if swap else expected
            response,wall=chat(f'{scenario}\nA: {l}\nB: {r}\nReply exactly A or B, no explanation.')
            answer=response['choices'][0]['message'].get('content','').strip()
            quality.append({'scenario':scenario,'swapped':swap,'expected':want,'response':answer,'valid':answer in ('A','B'),'correct':answer==want,'wall_seconds':wall,'timings':response.get('timings',{})})
    generation=[]
    for i in range(3):
        response,wall=chat('Explain how to diagnose Kubernetes ImagePullBackOff safely using read-only evidence. Discuss events, registry reachability, image references, authentication configuration and uncertainty. Write a detailed checklist.',128,True)
        timings=response.get('timings',{})
        generation.append({'wall_seconds':wall,'usage':response.get('usage',{}),'timings':timings,'response':response['choices'][0]['message'].get('content','')})
    result={'model':a.label,'file':portable(a.model),'backend':'Vulkan' if a.gpu_layers else 'CPU','command':[portable(arg) for arg in cmd],'load_seconds':load_seconds,'quality':quality,'correct':sum(q['correct'] for q in quality),'valid':sum(q['valid'] for q in quality),'cases':len(quality),'generation':generation,'generation_tokens_per_second_mean':statistics.mean(x['timings']['predicted_per_second'] for x in generation),'process_isolation':'no other llama-server/llama-bench/ollama found before start'}
    status=pathlib.Path(f'/proc/{proc.pid}/status').read_text()
    result['process_memory_kib']={line.split(':')[0]:int(line.split()[1]) for line in status.splitlines() if line.startswith(('VmRSS:','VmHWM:'))}
    out.write_text(json.dumps(result,indent=2)+'\n')
    print(json.dumps({k:result[k] for k in ('model','backend','load_seconds','correct','valid','cases','generation_tokens_per_second_mean')},indent=2))
finally:
    proc.terminate()
    try:proc.wait(timeout=15)
    except subprocess.TimeoutExpired:proc.kill();proc.wait()
    log.close()
