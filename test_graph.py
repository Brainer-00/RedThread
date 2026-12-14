"""Regression checks for graph visibility, classification and motion configuration."""
from rdflib import Literal
from knowledge import Report, N, entity, build, infer, add_verification_context
from sources import extract_local
from ui.graph import make_network
import json

def test():
    case=extract_local(Report('C01','Case','MrBeast giveaway on Discord.'))
    selected=extract_local(Report('R01','Matching giveaway','MrBeast giveaway on Discord.','https://www.reddit.com/r/Scams/comments/example'))
    context=Report('R02','Public advisory','Official advice.','https://karachipolice.gov.pk/public-announcement/example')
    excluded=extract_local(Report('R03','Unrelated','Parcel delivery SMS requests payment.','https://news.example.com/article'))
    reports=[case,selected,context,excluded]
    base=build(reports[:2],case_id='C01')
    original,derived=infer(base)
    add_verification_context(base,'C01',[context])
    add_verification_context(base,'C01',[excluded],background=True)
    graph,new=infer(base)
    assert derived==new
    net,meta,center=make_network(graph,reports,'C01',['Report','Tactic','Platform','Campaign'],True)
    ids={r.id:str(entity('report',r.id)) for r in reports}
    assert all(node in meta for node in ids.values())
    assert [meta[ids[r]]['category'] for r in ('C01','R01','R02','R03')]==['case','selected','verification','background']
    for r in ('R01','R02','R03'):
        edges=[e for e in net.edges if e['from']==str(center) and e['to']==ids[r] and not e.get('derived')]
        assert edges and any(not e.get('hidden') for e in edges),r
        assert meta[ids[r]]['links'][0]['url']==next(q.source for q in reports if q.id==r)
    assert meta[ids['R03']]['facts']==[]
    assert all(n['physics'] for n in net.nodes if n['id']!=str(center))
    assert json.loads(net.options if isinstance(net.options,str) else json.dumps(net.options))['physics']['enabled']
    net2,meta2,_=make_network(graph,reports,'C01',['Report'],False)
    assert not any(e.get('derived') for e in net2.edges)
    assert len(meta2)==4
    net3,meta3,_=make_network(graph,reports,'C01',[],False)
    assert list(meta3)==[str(center)]
    print('PASS: all source classes, unchanged inference, graph filters and motion.')

if __name__=='__main__': test()
