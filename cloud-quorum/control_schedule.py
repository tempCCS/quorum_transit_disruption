"""Frozen workload shared by the geographic and single-host SCION deployments."""
import json
import random
from pathlib import Path

HERE = Path(__file__).resolve().parent
B, C, D = "s3", "s4", "s1"
FIRST = {B:"r2", C:"r1", D:"direct"}
ROUTES = ("r1","r2")
BLOCK = {C:{"r1":"access"},D:{"r1":"access"}}
DEADLINES = [65,80,135,150,200,500,750,900]


def schedule():
    blocks = [[] for _ in range(24)]
    def add(family, policy, event, first=FIRST, retry=None, impair=None,
            n=24, rule="weight", **fields):
        for b in range(n):
            blocks[b].append(dict(family=family,policy=policy,event=event,block=b,
                first=first,retry=retry or {},impair=impair or {},rule=rule,**fields))
    primary = dict(FIRST)
    primary[D]="r1"
    for event,imp in (("healthy",{}),("restricted",BLOCK),("C silent",{**BLOCK,C:{"r1":"silent","r2":"silent"}})):
        for who,name in ((None,"installed"),(C,"buy C"),(D,"buy D")):
            first=dict(primary)
            if who: first[who]="r2"
            add("purchase",name,event,first,impair=imp)
        add("purchase","buy C standby",event,primary,{C:[55,"r2"]},imp)
    for event, routes in (("healthy",()),("r1 slow",("r1",)),("r2 slow",("r2",)),("both slow",ROUTES)):
        imp={s:{r:95 for r in routes} for s in (B,C,D)}
        for who,wait in ((None,0),(B,20),(D,20),(D,55)):
            add("pairs","split" if not who else f"{who}@{wait}",event,
                {B:"r1",C:"r2",D:"r1"},{who:[wait,"r2"]} if who else {},imp,rule="count")
        for first in ROUTES:
            for w in [None,1,10,25,75]:
                add("contacts",first if w is None else f"{first}@{w}",event,
                    dict(FIRST, **{C:first}),{C:[w,"r2" if first=="r1" else "r1"]} if w else {},
                    {C:{r:95 for r in routes}},n=12)
        for name,first in (("purchased","direct"),("informed","r2" if routes==("r1",) else "r1")):
            add("contacts",name,event,dict(FIRST,**{C:first}),impair={C:{r:95 for r in routes}},n=12)
    for kind in ("access","transit","silent"):
        for wait in [None,10]:
            add("filter","single" if wait is None else "retry",kind,
                retry={} if wait is None else {C:[wait,"r2"]},impair={C:{"r1":kind}})
    for delay in (0,120,420,670):
        for style,first,retry in (("initial","r2",{}),("standby","r1",{C:[55,"r2"]})):
            add("delay",style,str(delay),dict(FIRST,**{C:first}),retry,
                {C:{"r1":"access","r2":delay}},n=12)
    for blocked in (False,True):
        for w in (0,10,20,25,28,29,30,55):
            add("timer",str(w),"restricted" if blocked else "healthy",
                dict(FIRST,**{C:"r1" if w else "r2"}),{C:[w,"r2"]} if w else {},
                {C:{"r2":120,**({"r1":"access"} if blocked else {})}},n=16)
    for corpus in ("native","quantile-native","quantile-tight","challenge"):
        jobs=json.loads((HERE.parent/"wan-tail"/corpus/"schedule.json").read_text())
        for j,job in enumerate(jobs):
            a,b=job["added_ms"]
            route="r2" if job["policy"]=="second-only" else "r1"
            w=job["timer"]
            blocks[j%len(blocks)].append(dict(family="wan-"+corpus,policy=job["policy"],
                event=str(job["deadline"]),block=j%len(blocks),rule="weight",trace=job,
                first=dict(FIRST,**{C:route}),retry={C:[w,"r2"]} if w<job["deadline"] else {},
                impair={C:{"r1":"silent" if a is None else a,"r2":"silent" if b is None else b}}))
    rng=random.Random(20261209)
    rows=[]
    for block in blocks:
        rng.shuffle(block)
        rows.extend(block)
    for i,row in enumerate(rows):
        row["round"]=f"qc-{i:05}"
    return rows
