'Groups offline alert evidence by asset and rule using event time.'
from collections import defaultdict

def analyze(data):
    idle=data["idle_seconds"]
    if type(idle) is not int or idle < 1:
        raise ValueError("idle_seconds must be a positive integer")
    seen={}
    groups=defaultdict(list)
    duplicates=0
    for event in data["alerts"]:
        key=event["event_id"]
        time=utc(event["timestamp"])
        fingerprint=(event["asset"],event["rule"],time)
        if key in seen:
            if seen[key]!=fingerprint:
                raise ValueError(f"conflicting alert ID {key}")
            duplicates+=1
            continue
        seen[key]=fingerprint
        groups[fingerprint[:2]].append((time,key))
    cases=[]
    for (asset,rule),rows in sorted(groups.items()):
        batch=[]
        for time,ident in sorted(rows):
            if batch and (time-batch[-1][0]).total_seconds()>idle:
                cases.append(case(asset,rule,batch))
                batch=[]
            batch.append((time,ident))
        cases.append(case(asset,rule,batch))
    return {"duplicates":duplicates,"cases":cases}

def case(asset,rule,rows):
    return {"asset":asset,"rule":rule,"first_seen":rows[0][0].isoformat(),"last_seen":rows[-1][0].isoformat(),"evidence_ids":[ident for _,ident in rows]}

import argparse
from datetime import datetime, timezone
import json
from pathlib import Path

def utc(value):
    t = datetime.fromisoformat(value.replace("Z", "+00:00"))
    if t.tzinfo is None:
        raise ValueError("timezone is required")
    return t.astimezone(timezone.utc)

def run_cli():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("file", type=Path)
    args=p.parse_args()
    try:
        result=analyze(json.loads(args.file.read_text(encoding="utf-8")))
    except (OSError, ValueError, TypeError, KeyError, AttributeError, OverflowError) as exc:
        p.error(str(exc))
    print(json.dumps(result, indent=2, sort_keys=True, allow_nan=False))

from hashlib import sha256

_legacy = analyze

def analyze(data):
    if "correlation" not in data:
        return _legacy(data)
    settings=data["correlation"]
    idle=settings["idle_seconds"]
    max_late=settings["allowed_lateness_seconds"]
    if type(idle) is not int or type(max_late) is not int or idle<1 or max_late<0:
        raise ValueError("invalid correlation windows")
    taxonomy=settings["rule_families"]
    weights={"low":1,"medium":2,"high":4,"critical":8}
    ordered=[]
    unique={}
    duplicates=0
    for event in data["alerts"]:
        eid=event["event_id"]
        when=utc(event["timestamp"])
        arrival=utc(event["ingested_at"])
        if when>arrival:
            raise ValueError(f"event {eid} time is later than ingestion")
        rule, source, asset=event["rule"],event["source"],event["asset"]
        severity=event["severity"]
        if severity not in weights or not all(isinstance(v,str) and v for v in (eid,rule,source,asset)):
            raise ValueError("invalid evidence identity or severity")
        family=taxonomy.get(rule,rule)
        identity=(asset,rule,source,severity,when)
        if eid in unique:
            if unique[eid][0]!=identity:
                raise ValueError(f"conflicting alert ID {eid}")
            duplicates+=1
            if arrival>=unique[eid][1]:
                continue
        unique[eid]=(identity,arrival)
    for eid,(ident,arrival) in unique.items():
        asset,rule,source,severity,when=ident
        family=taxonomy.get(rule,rule)
        ordered.append((arrival,eid,when,asset,family,rule,source,severity))
    high_water={}
    late=[]
    accepted=defaultdict(list)
    for arrived,eid,when,asset,family,rule,source,severity in sorted(ordered):
        key=(asset,family)
        high=high_water.get(key,when)
        late_by=(high-when).total_seconds()
        if late_by>max_late:
            late.append({"event_id":eid,"asset":asset,"family":family,"late_by_seconds":late_by,"watermark_utc":high.isoformat()})
            continue
        high_water[key]=max(high,when)
        accepted[key].append((when,eid,rule,source,severity))
    cases=[]
    for (asset,family),rows in sorted(accepted.items()):
        batch=[]
        for row in sorted(rows):
            if batch and (row[0]-batch[-1][0]).total_seconds()>idle:
                cases.append(family_case(asset,family,batch,weights))
                batch=[]
            batch.append(row)
        if batch:
            cases.append(family_case(asset,family,batch,weights))
    return {"cases":cases,"duplicates":duplicates,"quarantined_late":late,"evidence_reconciled":sum(len(x["evidence"]) for x in cases)+len(late)+duplicates}

def family_case(asset,family,rows,weights):
    rules=sorted({r[2] for r in rows})
    key=json.dumps([asset,family,rows[0][1]],separators=(",",":"))
    scores={}
    for _,_,_,source,severity in rows:
        scores[source]=max(scores.get(source,0),weights[severity])
    score=sum(scores.values())
    return {"case_id":"case-"+sha256(key.encode()).hexdigest()[:16],"asset":asset,"family":family,
            "first_seen":rows[0][0].isoformat(),"last_seen":rows[-1][0].isoformat(),
            "source_count":len(scores),"rules":rules,"triage_weight":score,
            "evidence":[{"event_id":eid,"timestamp_utc":t.isoformat(),"source":source,"rule":rule,"severity":severity} for t,eid,rule,source,severity in rows]}

if __name__ == "__main__":
    run_cli()
