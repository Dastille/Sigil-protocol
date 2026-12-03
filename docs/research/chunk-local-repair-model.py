#!/usr/bin/env python3
"""Layout model for chunk-local vs cross-chunk repair data (docs/CHUNK-LOCAL-REPAIR-DESIGN.md).
This is a counting model, not an implementation: it never encodes or decodes anything.
Run: python3 chunk-local-repair-model.py
Success of a damaged copy is decided only from which byte ranges are lost:
 - a shard is lost when the damage touches any of its bytes;
 - a star survives when >= K of its 16 shards are intact (Reflection K=12, Seal K=8);
 - the model of 'current' is checked against real runs (chunk-local-repair-results.jsonl).
Star geometry is the one measured on real packs: 4 MiB plaintext per star, stored = plain*16/K + ~4 KB.
"""
import random,sys,json,math,os
def stars_for(plain,chunk=4<<20,K=12):
    sizes=[]
    left=plain
    while left>0:
        c=min(left,chunk); left-=c
        sizes.append(math.ceil(c/K)*16+4000)   # stored bytes of that star (approx)
    return sizes
def lost_intervals(kind,frac,pos,total):
    k=int(total*frac)
    if kind=='burst': s=int(pos*(total-k)); return [(s,s+k)]
    if kind=='headdrop': return [(0,k)]
    if kind=='truncate': return [(total-k,total)]
def shard_table(sizes):
    """list of (star, shard, start, end) in file order, 16 equal shards per star."""
    t=[];off=0
    for i,s in enumerate(sizes):
        w=s/16
        for j in range(16): t.append((i,j,off+j*w,off+(j+1)*w))
        off+=s
    return t,off
def touched(a,b,iv): return any(a<e and b>s for s,e in iv)
def cur(sizes,K,iv):
    t,total=shard_table(sizes)
    ok=[0]*len(sizes)
    for i,j,a,b in t:
        if not touched(a,b,iv): ok[i]+=1
    return all(x>=K for x in ok)
def parity_star(sizes,K,iv,G,R):
    """R parity stars per group of G stars; parity star = 16 shards, column j = RS over the group's shard j.
    Damage may also hit parity stars (placed after their group)."""
    # lay out: group stars then R parity stars (size = max star in group)
    lay=[];grp=[]
    for g in range(0,len(sizes),G):
        m=sizes[g:g+G]; lay+=m+[max(m)]*R; grp.append((len(lay)-len(m)-R,len(m),R))
    t,total=shard_table(lay)
    lostshard=set()
    for i,j,a,b in t:
        if touched(a,b,iv): lostshard.add((i,j))
    # damage defined on the *original* byte span: scale so the same absolute bytes are hit
    for (s0,n,r) in grp:
        stars=list(range(s0,s0+n+r))
        cols=[[ (i,j) in lostshard for i in stars] for j in range(16)]
        lost={i:{j for j in range(16) if (i,j) in lostshard} for i in stars}
        changed=True
        while changed:
            changed=False
            for i in stars[:n]:           # in-star decode
                if lost[i] and 16-len(lost[i])>=K: lost[i]=set(); changed=True
            for i in stars[n:]:
                if lost[i] and 16-len(lost[i])>=K: lost[i]=set(); changed=True
            for j in range(16):           # column decode, up to r erasures
                er=[i for i in stars if j in lost[i]]
                if er and len(er)<=r:
                    for i in er: lost[i].discard(j)
                    changed=True
        if any(len(lost[i])>0 and 16-len(lost[i])<K for i in stars[:n]): return False
    return True
def interleave(sizes,K,iv,G):
    """Same bytes stored, but within a group the shard order is column-major: shard j of every star, then j+1..."""
    lay_groups=[sizes[g:g+G] for g in range(0,len(sizes),G)]
    off=0; bad={}
    for grp in lay_groups:
        w=[s/16 for s in grp]
        for j in range(16):
            for si,s in enumerate(grp):
                a=off; b=off+w[si]; off=b
                if touched(a,b,iv): bad[(id(grp),si)]=bad.get((id(grp),si),0)+1
    total=off
    return bad,lay_groups
def interleave_ok(sizes,K,iv_fn,G):
    # iv depends on total which equals sum(sizes) for interleave
    total=sum(sizes); iv=iv_fn(total)
    ok=True
    off=0
    for g in range(0,len(sizes),G):
        grp=sizes[g:g+G]; cnt=[0]*len(grp)
        for j in range(16):
            for si,s in enumerate(grp):
                a=off; b=off+s/16; off=b
                if not touched(a,b,iv): cnt[si]+=1
        if any(c<K for c in cnt): ok=False
    return ok
def block_parity(sizes,K,iv_fn,rho,maxblocks=255):
    """Global parity over equal blocks (PAR2-like, GF(256) so <=255 blocks per codeword-group):
    stored bytes split into B blocks, plus ceil(rho*B) parity blocks in one trailing region."""
    total=sum(sizes)
    B=int(maxblocks/(1+rho)); R=max(1,math.ceil(rho*B)); bs=total/B
    full=total+R*bs; iv=iv_fn(full)
    lost=0
    for b in range(B+R):
        if touched(b*bs,(b+1)*bs,iv): lost+=1
    # data blocks lost must be <= R minus lost parity blocks (any R of B+R blocks rebuild)
    return lost<=R
def rate(f,N=400):
    return sum(f(random.random()) for _ in range(N))/N
def hybrid(plain,iv_fn,kin=14,rho=1/6,chunk=4<<20):
    """Equal stored bytes to the current 12/16: in-star 14/16 plus block parity rho on top (1.143*1.167=1.334).
    Conservative: success if the in-star code alone copes, or the global code alone copes."""
    sizes=stars_for(plain,chunk,K=kin); total=sum(sizes)
    iv=iv_fn(total)
    if cur(sizes,kin,iv): return True
    return block_parity(sizes,kin,iv_fn,rho)
def fidelity():
    # model 'current' vs the real default-chunk runs on a 38,000,000-byte random file (chunk-local-repair-results.jsonl)
    sizes=stars_for(38_000_000,K=12); total=sum(sizes)
    agree=n=0; bad=[]
    for l in open(os.path.join(os.path.dirname(os.path.abspath(__file__)),'chunk-local-repair-results.jsonl')):
        r=json.loads(l)
        c=r['cfg']
        if c['size']!=38_000_000 or 'chunk' in c or 'mode' in c: continue
        iv=lost_intervals(r['kind'],r['frac'],r['pos'],total)
        m=cur(sizes,12,iv); n+=1; agree+= (m==r['ok'])
        if m!=r['ok']: bad.append((r['kind'],r['frac'],r['pos'],r['ok'],m))
    return agree,n,bad
if __name__=='__main__':
    a,n,bad=fidelity(); print(f"model 'current' vs real runs (38 MB random file): {a}/{n} trials agree; disagreements (kind,frac,pos,real,model): {bad}")
    random.seed(3)
    K=12
    cases={'mp4-like 38 MB (10 stars)':38_000_000,'mp3-like 4.36 MB (2 stars)':4_356_000}
    out={}
    for name,plain in cases.items():
        sizes=stars_for(plain,K=K); total=sum(sizes)
        print(f"\n## {name}: {len(sizes)} stars, stored {total}  (last star {sizes[-1]} B = {sizes[-1]/total:.1%} of file)")
        rows=[]
        for kind,fracs in (('burst',[0.02,0.03,0.05,0.10,0.20]),('headdrop',[0.02,0.05,0.10]),('truncate',[0.01,0.05,0.10])):
            for fr in fracs:
                def mk(total): return lambda pos: lost_intervals(kind,fr,pos,total)
                r_cur=rate(lambda p: cur(sizes,K,lost_intervals(kind,fr,p,total)))
                r_par=rate(lambda p: parity_star(sizes,K,lost_intervals(kind,fr,p,total),10,1))
                r_il =rate(lambda p: interleave_ok(sizes,K,lambda T: lost_intervals(kind,fr,p,T),10))
                r_b5 =rate(lambda p: block_parity(sizes,K,lambda T: lost_intervals(kind,fr,p,T),0.05))
                r_b10=rate(lambda p: block_parity(sizes,K,lambda T: lost_intervals(kind,fr,p,T),0.10))
                r_hy=rate(lambda p: hybrid(plain,lambda T: lost_intervals(kind,fr,p,T)))
                print(f"{kind:9s} {fr:5.0%}  hybrid-equal-bytes {r_hy:4.0%} | current {r_cur:4.0%} | 1 parity star/10 {r_par:4.0%} | interleave {r_il:4.0%} | block parity 5% {r_b5:4.0%} | block parity 10% {r_b10:4.0%}")
