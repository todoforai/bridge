"""Run from bridge after make build/acp-relay. localhost:1234 = llama-server -a tiny -np 1 -n 16 --temp 0."""
import sys, threading, json, os, subprocess, time, statistics, http.client, signal
signal.alarm(120)
os.environ['TFA_LMSTUDIO_MODEL']='tiny'
relay=['build/acp-relay']
agent=['tfa-agent','lmstudio']
text='Count from one to twenty.'
metrics={}
def now(): return time.perf_counter_ns()/1e6
def add(k,v): metrics.setdefault(k,[]).append(v)
def start(cmd): return subprocess.Popen(cmd, stdin=-1,stdout=-1)
def end(p,k):
    t=now();p.stdin.close();assert p.wait()==0;add(k+' exit',now()-t)
def line_write(p,data): p.stdin.write(data);p.stdin.flush()
def line(p,data):
    p.stdin.write(data);p.stdin.flush();return p.stdout.readline()
def rpc(p,i,m,params,k=None,t=None):
    wire=json.dumps(dict(jsonrpc='2.0',id=i,method=m,params=params)).encode()+b'\n'
    sent=now(); data=json.loads(line(p,wire));out='';chunks=0
    while 'method' in data:
        u=data['params']['update']
        if u['sessionUpdate']=='agent_message_chunk' and u['content']['text']:
            if not chunks:
                first=now();add(k+' first',first-sent);add(k+' start->first',first-t)
            chunks+=1;out+=u['content']['text']
        data=json.loads(p.stdout.readline())
    if k: add(k+' chunks',chunks)
    assert data['id']==i and 'result' in data,data
    return out

def run(cmd,k):
    t=now();p=start(cmd);rpc(p,1,'initialize',dict(protocolVersion=1,clientCapabilities={'terminal':False}));rpc(p,2,'session/new',dict(cwd=os.getcwd(),mcpServers=[]));ready=now()
    out=rpc(p,3,'session/prompt',dict(sessionId='1',prompt=[dict(type='text',text=text)]),k,t);assert out and (not expected or out==expected),(out,expected)
    done=now();add(k+' init',ready-t);add(k+' turn',done-ready);add(k+' full',done-t);end(p,k)

def request(stream=False):
    t=now();c=http.client.HTTPConnection('127.0.0.1',1234)
    c.request('POST','/v1/chat/completions',json.dumps(dict(model='tiny',messages=[dict(role='user',content=text)],stream=stream)),{'Content-Type':'application/json'})
    r=c.getresponse();assert r.status==200
    if stream:
        for chunk in r:
            if b'data: {' in chunk and json.loads(chunk[6:])['choices'][0]['delta'].get('content'):
                add('HTTP first text',now()-t);break
        r.read();add('HTTP SSE full',now()-t);return
    d=json.load(r);total=now()-t;tim=d['timings'];add('HTTP full',total);add('prefill',tim['prompt_ms']);add('decode',tim['predicted_ms']);add('HTTP residual',total-tim['predicted_ms']-tim['prompt_ms']);add('tokens',tim['predicted_n']);c.close();return d['choices'][0]['message']['content']

mode=sys.argv[1] if len(sys.argv)>1 else 'bridge'
if mode!='all':
    # One small probe, no warmup or unrelated tests. Reuse an already warm server.
    expected=None
    for _ in range(int(sys.argv[2]) if len(sys.argv)>2 else 1):
        if mode=='http': request(True)
        elif mode=='acp': run(agent,mode)
        elif mode=='bridge': run(relay+agent,mode)
        else: raise SystemExit('usage: acp_bench.py [http|acp|bridge|all [runs]]')
else:
    expected=request();metrics.clear();print('model:',repr(expected),flush=True)
    for i in range(20):
        request();request(True)
        for k,cmd in [('ACP',agent),('bridge',relay+agent)][::1 if i%2 else -1]:run(cmd,k)
    for k,cmd in [('pipe',['cat']),('relay',relay+['cat'])]:
        p=start(cmd)
        for n in (128,4096,65536,262144):
            payload=b'x'*(n-1)+b'\n'
            for j in range(51):
                t=now()
                if n>4096:
                    worker=threading.Thread(target=line_write,args=(p,payload));worker.start()
                    assert p.stdout.readline()==payload;worker.join()
                else: assert line(p,payload)==payload
                if j:add(f'{k} {n}',now()-t)
        end(p,k)
for key,data in metrics.items():
    unit = '' if key.endswith('chunks') else ' ms'
    tail = f' p95={sorted(data)[int(.95*(len(data)-1))]:.3f}{unit}' if len(data)>=20 else ''
    print(f'{key:20} n={len(data)} median={statistics.median(data):.3f}{unit}{tail}')
