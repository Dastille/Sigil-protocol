#!/usr/bin/env python3
"""Bounded damage runs on a random-byte file sealed into a large-file pack
(docs/CHUNK-LOCAL-REPAIR-DESIGN.md). One run seals the file, damages a copy, runs
`sigil mend` then `sigil unseal`, and compares the result with the original by SHA-256.

  SIGIL=/path/to/sigil WORK=/scratch/dir python3 chunk-local-repair-measure.py CONFIG_JSON

CONFIG_JSON example (the default-chunk row of the results file):
  {"size":38000000,"out":"results.jsonl","pos":[0.05,0.33,0.5,0.8],
   "plan":[["burst",[0.01,0.02,0.025,0.03,0.04,0.05]],["headdrop",[0.01,0.02,0.03,0.05]],["truncate",[0.01,0.05,0.1]]]}
Add "chunk": BYTES for --chunk. Memory figures in the note were taken with a separate small launcher (wait4 on the child),
not by this script.
"""
import os,sys,json,random,subprocess,hashlib,resource,time
S=os.environ.get('SIGIL','sigil')          # the sigil binary
D=os.environ.get('WORK','.')              # scratch folder for the test files
def sha(p):
    h=hashlib.sha256()
    with open(p,'rb') as f:
        while True:
            b=f.read(1<<20)
            if not b:break
            h.update(b)
    return h.hexdigest()
def run(args,cwd=D):
    t=time.time()
    r=subprocess.Popen([S]+args,cwd=cwd,stdout=subprocess.PIPE,stderr=subprocess.PIPE)
    _,st,ru=os.wait4(r.pid,0)
    r.stdout.close(); r.stderr.close()
    return os.waitstatus_to_exitcode(st), ru.ru_maxrss/1024, time.time()-t
def mk(size,seed=1):
    rnd=random.Random(seed)
    with open(f'{D}/src.bin','wb') as f:
        left=size
        while left>0:
            n=min(left,1<<20); f.write(rnd.randbytes(n)); left-=n
def seal(chunk=None,mode=None):
    a=['seal','-o','p.sg1','--force']
    if chunk: a+=['--chunk',str(chunk)]
    if mode: a+=['--mode',mode]
    a.append('src.bin')
    return run(a)
def damage(kind,frac,pos,data):
    n=len(data); k=int(n*frac); b=bytearray(data)
    if kind=='burst':
        s=int(pos*(n-k)); b[s:s+k]=os.urandom(k)
    elif kind=='headdrop': b=b[k:]
    elif kind=='truncate': b=b[:n-k]
    return bytes(b)
def trial(kind,frac,pos,want,data):
    open(f'{D}/bad.sg1','wb').write(damage(kind,frac,pos,data))
    for f in ('m.sg1','o.bin'):
        try: os.remove(f'{D}/{f}')
        except FileNotFoundError: pass
    rc,rss,t=run(['mend','bad.sg1','-o','m.sg1'])
    ok=False
    if rc==0:
        rc2,_,_=run(['unseal','m.sg1','-o','o.bin'])
        ok = rc2==0 and sha(f'{D}/o.bin')==want
    return ok,rss,t
if __name__=='__main__':
    cfg=json.loads(sys.argv[1])
    mk(cfg['size'])
    want=sha(f'{D}/src.bin')
    rc,rss,t=seal(cfg.get('chunk'),cfg.get('mode'))
    data=open(f'{D}/p.sg1','rb').read()
    print(json.dumps({'cfg':cfg,'seal_rc':rc,'seal_rss_mib':round(rss),'seal_s':round(t,1),'plain':cfg['size'],'stored':len(data),'ratio':round(len(data)/cfg['size'],3)}),flush=True)
    out=open(cfg['out'],'a')
    for kind,fracs in cfg['plan']:
        for fr in fracs:
            for pos in cfg.get('pos',[0.5]):
                ok,rss,t=trial(kind,fr,pos,want,data)
                rec={'kind':kind,'frac':fr,'pos':pos,'ok':ok,'secs':round(t,1)}
                print(json.dumps(rec),flush=True); out.write(json.dumps({**rec,'cfg':{k:v for k,v in cfg.items() if k!='plan'}})+'\n'); out.flush()
