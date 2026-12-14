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
    from knowledge import Report
    from sources import extract_local
    from investigation import assessment, public_domain, research_queries
    case=extract_local(Report('C01','Submitted','A job offer requested an advance fee at sample-test.example.'))
    other=extract_local(Report('R01','Public report','A job offer requested an advance fee at sample-test.example.','https://news.example/report'))
    g,_=infer(build([case,other],case_id='C01'))
    assert assessment(g,'C01')['status']=='Precaution advised'
    assert assessment(g,'C01')['public_matches']==1
    assert assessment(g,'C01')['domain_matches']==1
    assert assessment(g,'C01')['patterns']==['Advance-fee recruitment']
    g,_=infer(build([Report('C01','Unknown','No details')],case_id='C01'))
    assert assessment(g,'C01')['status']=='Unresolved'
    g,_=infer(build([Report('C01','Unknown','No details')],case_id='C01',reputation={'domain':'sample-test.example','malicious':1,'suspicious':0}))
    assert assessment(g,'C01')['reputation_flag']
    assert public_domain('https://www.test-site.com/path')=='www.test-site.com'
    assert all('sample-test.example' not in q for q,_ in research_queries(case,'',True))
    campaign=extract_local(Report('C01','Case','A compromised Discord account sent a MrBeast giveaway promoting a crypto casino.'))
    graph,_=infer(build([campaign],case_id='C01'))
    result=assessment(graph,'C01')
    assert result['status']=='Precaution advised' and result['account_review']
    assert 'Celebrity giveaway lure' in result['patterns']
    assert any('MrBeast' in q for q,_ in research_queries(campaign,'',True))
    assert any('revoke unfamiliar sessions' in s for s in result['next_steps'])
    from sources import source_link
    assert source_link('https://www.bitdefender.com/en-us/blog/example')
    assert not source_link('https://www.bitdefender.com/en-us/blog/example',{'bitdefender.com'})
    assert not source_link('https://bitdefender.com.evil.example/report')
    assert not source_link('https://reddit.com/r/example')
    from sources import report_destination
    assert report_destination('https://news.example.com/report')
    assert not report_destination('https://www.bad-site.com/report',{'bad-site.com'})
    assert not report_destination('https://bad-site.com/report',{'www.bad-site.com'})
    assert not report_destination('https://localhost/report')
    assert not report_destination('javascript:alert(1)')
    from sources import publication_date, domain_candidate
    from investigation import full_investigation
    from unittest.mock import patch
    assert publication_date('2025-06-12T12:00:00Z')=='2025-06-12'
    assert publication_date('3 days ago')==''
    assert not domain_candidate('default.aspx')
    assert any('site:facebook.com' in q for q,_ in research_queries(campaign,'',True))
    assert any('site:instagram.com' in q for q,_ in research_queries(campaign,'',True))
    assert not research_queries(Report('C01','Case','is this real?'),'',True)
    events=[]
    with patch('investigation.transcribe',return_value='MrBeast giveaway promoting a crypto casino on Discord') as vision, patch('investigation.extract_ai',side_effect=lambda rows,*a,**kw:[extract_local(x) for x in rows]), patch('investigation.interpretation',return_value='Review this offer.'):
        rs,rep,qs,warnings,note=full_investigation('Is this real?','','','test','model','','','model',[('image/png',b'x')],lambda m,source=None,stage=None:events.append(m))
        assert vision.called and 'MrBeast' in rs[0].text and note=='Review this offer.'
        assert any('screenshot' in m.lower() for m in events)
    from investigation import investigate
    queries_seen=[]
    def mock_search(query,*args,**kwargs):
        queries_seen.append(query)
        return [Report('R01','MrBeast fake giveaway report','MrBeast giveaway scam promoting a crypto casino.','https://www.bitdefender.com/en-us/blog/example')]
    with patch('investigation.transcribe',return_value='MR BEAST GIVEAWAY. CLAIM YOUR FREE BONUS. CRYPTO CASINO.'), patch('investigation.extract_ai',side_effect=lambda rows,*a,**kw:[extract_local(x) for x in rows]), patch('investigation.plan_research',return_value={}), patch('investigation.search',side_effect=mock_search), patch('investigation.read_public_source',side_effect=lambda r,*a:r):
        rs,_,qs,_=investigate('Is this real?','',fire_key='mock',gem_key='mock',research=True,community=True,images=[('image/png',b'x')])
        assert any('MrBeast' in q for q in queries_seen)
        assert len(rs)>1 and qs
        gg,_=infer(build(rs,case_id='C01'))
        assert assessment(gg,'C01')['brand_pattern_matches']>=1
    public=extract_local(Report('R01','Report','MrBeast giveaway scam promoting a crypto casino.','https://news.example.com/article'))
    gg,_=infer(build([campaign,public],case_id='C01'))
    assert (entity('report','C01'),N.publicBrandPattern,entity('report','R01')) in gg
    from sources import is_social_post
    assert not is_social_post('https://www.reddit.com/r/Scams','reddit.com')
    assert is_social_post('https://www.instagram.com/p/example/','instagram.com')
    from sources import search_publication_date, article_date
    assert search_publication_date('2025-05-12')[0]=='2025-05-12'
    assert 'approximate' in search_publication_date('2 days ago')[1]
    assert article_date({},'Published: June 12, 2025\nText')[0]=='2025-06-12'
    assert article_date({},'Scam happened on June 12, 2025')[0]==''
    assert article_date({},'Published 13:01 10 Dec 2025 GMT')[0]=='2025-12-10'
    metadata={'og:type':'article','ogTitle':'Public warning - Publisher','modifiedTime':'2025-12-12T12:00:00Z'}
    assert article_date(metadata,'# Public warning\n\n- October 2, 2025\n\nArticle body')==('2025-10-02','Article header date')
    assert article_date(metadata,'# Public warning\n\n- November 26, 2025\n\nArticle body')[0]=='2025-11-26'
    assert article_date(metadata,'# Public warning\n\nA report about an incident.\n\n- October 2, 2025')[0]==''
    assert article_date(metadata,'# Other title\n\n- October 2, 2025')[0]==''
    assert article_date({'modifiedTime':'2025-10-02'},'No publication date')[0]==''
    assert article_date({'publication_date':'2025-11-26'},'')[0]=='2025-11-26'
    from investigation import relevance
    unrelated=extract_local(Report('R99','Unrelated','MrBeast controversy and criticism.','https://www.youtube.com/watch?v=example'))
    assert relevance(campaign,unrelated)=='Background / unmatched'
    publisher=extract_local(Report('R99','News','Read more at www.ladbible.com','https://www.ladbible.com/news/story'))
    assert not publisher.domains
    for host in ('reddit.com','www.reddit.com','localhost','https://private.example'):
        try: public_domain(host)
        except ValueError: pass
        else: raise AssertionError('Non-specific or private domain accepted: '+host)
    from investigation import domain_reputation
    from unittest.mock import Mock
    mock=Mock(); mock.json.return_value={'data':{'attributes':{}}}
    with patch('investigation.requests.get',return_value=mock):
        try: domain_reputation('test-site.com','mock')
        except ValueError: pass
        else: raise AssertionError('Missing scan statistics must not look like clean results')
    mock.json.return_value={'data':{'attributes':{'last_analysis_stats':{'malicious':0,'suspicious':0,'harmless':55,'undetected':37}}}}
    with patch('investigation.requests.get',return_value=mock):
        rep=domain_reputation('test-site.com','mock')
        assert rep['malicious']==0 and rep['undetected']==37
    # Regression: a traffic e-challan query is not a parcel-delivery scam.
    from sources import extract_ai
    from investigation import reasoning_match, VERIFICATION, BACKGROUND
    text='I received a link to pay my traffic e challen through SMS in Karachi. Is this legitimate?'
    with patch('sources.routed_chat',return_value=([{'id':'C01','tactics':{'fake_delivery':'link to pay my traffic e challen through SMS'},'platforms':{'SMS':'SMS'}}],'mock')):
        fine=extract_ai([Report('C01','Case',text)],'mock')[0]
    assert 'fake_delivery' not in fine.tactics and 'SMS' in fine.platforms
    qs=research_queries(fine,'',True)
    assert any('karachipolice.gov.pk' in q for q,_ in qs)
    assert any('official verification' in q for q,_ in qs)
    assert all('parcel' not in q.lower() for q,_ in qs)
    parcel=extract_local(Report('R01','Package delivery scam','Parcel delivery SMS requests payment.','https://news.example.com/parcel'))
    advisory=extract_local(Report('R02','Karachi e-challan fraud warning','Karachi traffic police warn against fake e-challan SMS payment links.','https://karachipolice.gov.pk/public-announcement/example'))
    foreign=extract_local(Report('R03','London parking fine SMS','London parking fine payment SMS scam.','https://news.example.com/london'))
    assert relevance(fine,parcel)==BACKGROUND and not reasoning_match(fine,parcel)
    assert relevance(fine,advisory)==VERIFICATION and not reasoning_match(fine,advisory)
    assert relevance(fine,foreign)==BACKGROUND
    assert not reasoning_match(campaign,parcel)
    selected=[r for r in (parcel,advisory,foreign) if reasoning_match(fine,r)]
    g,_=infer(build([fine]+selected,case_id='C01'))
    assert assessment(g,'C01')['public_matches']==0
    assert assessment(g,'C01')['status']=='Unresolved'
    # Context sources must be visible/exportable without contributing scam-pattern facts.
    from knowledge import add_verification_context
    from rdflib import RDF, Literal
    from sources import source_link, report_destination
    portal=Report('R04','TRACS','Traffic e-challan verification.','https://tracs.sindhpolice.gov.pk/')
    base_context=build([fine],case_id='C01')
    add_verification_context(base_context,'C01',[advisory,portal])
    context_graph,new_facts=infer(base_context)
    assert (entity('report','C01'),N.contextVerification,entity('report','R02')) in context_graph
    assert (entity('report','R04'),RDF.type,N.Report) in context_graph
    assert (entity('report','R04'),N.publicReport,Literal(True)) not in context_graph
    assert not list(context_graph.objects(entity('report','R02'),N.usesTactic))
    assert assessment(context_graph,'C01')['public_matches']==0
    assert assessment(context_graph,'C01')['status']=='Unresolved'
    assert not new_facts
    add_verification_context(base_context,'C01',[parcel,foreign],background=True)
    all_graph,all_derived=infer(base_context)
    assert (entity('report','C01'),N.retrievedReport,entity('report','R01')) in all_graph
    assert not list(all_graph.objects(entity('report','R01'),N.usesTactic))
    assert all_derived==new_facts and assessment(all_graph,'C01')==assessment(context_graph,'C01')
    assert source_link(portal.source) and report_destination(portal.source)
    assert not source_link(portal.source,{'sindhpolice.gov.pk'})
    assert not source_link('https://tracs.sindhpolice.gov.pk/?next=example')
    assert not source_link('https://tracs.sindhpolice.gov.pk.evil.com/')
    from ui.rule_notation import RULE_NOTATION, WARNING_PAIRS
    from knowledge import RULES
    assert set(RULE_NOTATION)=={name.split(' · ')[0] for name in RULES}
    assert len(WARNING_PAIRS)==7
    print(f'PASS: evidence withdrawal, shared tactic, independence, idempotence. {len(base)} base / {len(derived)} derived triples.')

if __name__=='__main__': test()
