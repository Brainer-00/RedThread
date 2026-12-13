from knowledge import N, build, infer, demo, entity

def test():
    rows=demo(); a,b=entity('report','R01'),entity('report','R02')
    edge=(a,N.possibleAssociation,b)
    base=build(rows,['work-offer.example'],[('R01','R02')]); graph,derived=infer(base)
    assert edge in graph and edge in derived and edge not in base
    assert (a,N.needsReview,None) in graph
    assert edge not in infer(build(rows,[],[('R01','R02')]))[0]
    assert edge not in infer(build(rows,['work-offer.example'],[]))[0]
    assert edge not in infer(build(rows[1:],['work-offer.example'],[('R01','R02')]))[0]
    assert (a,N.similarPattern,entity('report','R04')) in graph
    assert (a,N.possibleAssociation,entity('report','R04')) not in graph
    assert not infer(graph)[1] # idempotent fixed point
    print(f'PASS: evidence withdrawal, shared tactic, independence, idempotence. {len(base)} base / {len(derived)} derived triples.')

if __name__=='__main__': test()
