"""Final release regression: input submission, analytics, RDF export and edge cases."""
import os
from unittest.mock import patch
from rdflib import Graph, Literal
from rdflib.compare import isomorphic
from streamlit.testing.v1 import AppTest
from knowledge import N, Report, entity, build, infer, add_verification_context, is_generic_domain
from investigation import public_domain, assessment
from sources import search, extract_local
from ui.timeline import analytics_data
from ui.graph import make_network

def test():
    # Always enabled, but invalid clicks do not call investigation or reserve a slot.
    with patch.dict(os.environ,{'ADMIN_PASSWORD':'test-password-123456789'},clear=False):
        app=AppTest.from_file('app.py',default_timeout=30).run()
        assert not app.exception
        assert not app.button(key='investigate').disabled
        assert not any(x.label=='Reveal current API keys' for x in app.checkbox)
        with patch('ui.workspace.run_investigation',side_effect=AssertionError('empty submission called a provider')):
            app.button(key='investigate').click().run()
        assert not app.exception and any('Describe the incident' in x.value for x in app.warning)
        case=extract_local(Report('C01','Submitted evidence','MrBeast giveaway on Discord.'))
        report=extract_local(Report('R01','Matching report','MrBeast giveaway on Discord.','https://www.reddit.com/r/Scams/comments/example',published='2025-06-12'))
        ctx=Report('R02','Topic advisory','A public advisory.','https://consumer.ftc.gov/advisory',published='2025-07-12')
        other=Report('R03','Unrelated source','Unrelated public report.','https://www.reddit.com/r/Scams/comments/other')
        payload=([case,report,ctx,other],None,[],[],'')
        # Change input and submit in one rerun (no separate blur/run).
        with patch('ui.workspace.run_investigation',return_value=payload) as runner:
            app.text_area(key='case_story').set_value(case.text)
            app.button(key='investigate').click().run()
            assert runner.called and runner.call_args.args[1][0]==case.text
        assert not app.exception,list(app.exception)
        assert any('Investigation findings' in x.value for x in app.subheader)
        assert any('Formal inference rules' in x.value for x in app.markdown)
        assert any('Local evidence-based assessment' in x.value for x in app.caption)
        counts={m.label:int(m.value) for m in app.metric if m.label in ('Reports collected','Verification sources','Reasoning reports','Background reports','Asserted RDF triples','Derived facts','Pattern matches','Brand + tactic matches')}
        assert counts['Reports collected']==3 and counts['Reasoning reports']==1 and counts['Background reports']==2
        assert counts['Pattern matches']==1 and counts['Brand + tactic matches']==1 and counts['Derived facts']>0
        app.radio[0].set_value('Example case').run()
        assert not app.exception,list(app.exception)
        assert int(next(m.value for m in app.metric if m.label=='Derived facts'))>0
        traffic=extract_local(Report('C01','Case','I received a challan in Karachi through SMS with a link to pay it. Is it real?'))
        advisory=extract_local(Report('R01','Karachi e-challan warning','Karachi Police warn about fake e-challan SMS payment links.','https://karachipolice.gov.pk/public-announcement/example'))
        unrelated=extract_local(Report('R02','Parcel warning','Parcel delivery scam in London.','https://consumer.ftc.gov/article'))
        for submitted,rows,expected in [(traffic,[advisory,unrelated],{'Verification sources':1,'Reasoning reports':0,'Background reports':1,'Derived facts':0,'Pattern matches':0,'Brand + tactic matches':0}), (extract_local(Report('C01','Case','A JazzCash caller asked me to share my OTP immediately.')),[],{'Verification sources':0,'Reasoning reports':0,'Background reports':0,'Derived facts':2,'Pattern matches':0,'Brand + tactic matches':0})]:
            fresh=AppTest.from_file('app.py',default_timeout=30).run()
            with patch('ui.workspace.run_investigation',return_value=([submitted]+rows,None,['test query'],[],'')):
                fresh.text_area(key='case_story').set_value(submitted.text)
                fresh.button(key='investigate').click().run()
            assert not fresh.exception,list(fresh.exception)
            observed={m.label:int(m.value) for m in fresh.metric if m.label in expected or m.label in ('Reports collected','Asserted RDF triples')}
            assert all(observed[k]==v for k,v in expected.items()),observed
            assert observed['Reports collected']==len(rows) and observed['Asserted RDF triples']>0
            assert any('No new facts were derived' in x.value for x in fresh.caption)==(expected['Derived facts']==0)
    # Actual analytics aggregation and true date coverage.
    public,dated,counts,platforms=analytics_data([case,report,ctx,other],'C01',['R01'])
    assert len(public)==3 and len(dated)==2 and sum(counts.values())==2
    assert platforms['Reddit']==2 and platforms['Web publications']==1
    assert analytics_data([case],'C01',[])[0]==[]
    malformed=Report('R04','Invalid date','Text','https://consumer.ftc.gov/other',published='yesterday')
    assert len(analytics_data([case,malformed],'C01',[])[1])==0
    # Round-trip actual RDF and provenance separation.
    base=build([case,report],case_id='C01'); first,derived=infer(base)
    add_verification_context(base,'C01',[ctx]); add_verification_context(base,'C01',[other],background=True)
    graph,new=infer(base)
    assert new==derived and assessment(first,'C01')==assessment(graph,'C01')
    assert isomorphic(graph,Graph().parse(data=graph.serialize(format='turtle'),format='turtle'))
    # A generic platform cannot be a reviewed infrastructure indicator.
    assert is_generic_domain('support.discord.com')
    for domain in ('www.discord.com','support.discord.com'):
        try: public_domain(domain)
        except ValueError: pass
        else: raise AssertionError('generic host was accepted')
    for r in (case,report):
        r.text+=' discord.com';r.domains['discord.com']='discord.com'
    base=build([case,report],['discord.com'],[('C01','R01')],case_id='C01')
    assert (entity('domain','discord.com'),N.reviewedIndicator,Literal(True)) not in base
    assert not list(infer(base)[0].triples((None,N.possibleAssociation,None)))
    # Two records sharing a publisher URL remain inspectable from its graph node.
    other.source=report.source
    base=build([case,report],case_id='C01');add_verification_context(base,'C01',[other],background=True)
    net,meta,_=make_network(infer(base)[0],[case,report,other],'C01',['Report','Source'],True)
    assert len(meta[str(entity('source',report.source))]['links'])==2
    # One malformed provider row does not discard the other results.
    with patch('sources.requests.post') as post:
        post.return_value.json.return_value={'success':True,'data':{'news':None,'web':[{'url':'https://[bad','title':'bad','description':'bad'}, {'url':'https://www.ftc.gov/article','title':'Valid','description':'Public warning'}]}}
        assert len(search('test','mock'))==1
    from sources import source_link, read_public_source
    assert not source_link('https://www.ftc.gov/article',{'ftc.gov'})
    assert source_link('https://www.ftc.gov/article')
    assert not source_link('https://www.ftc.gov/')
    with patch('sources.requests.post') as post:
        post.return_value.json.return_value={'success':True,'data':{'news':123,'web':[{'url':'https://www.ftc.gov/article','description':'Valid excerpt'}]}}
        assert len(search('test','mock'))==1
        post.return_value.json.return_value={'success':True,'data':None}
        source=Report('R09','Existing','Retained excerpt','https://www.ftc.gov/article')
        assert read_public_source(source,'mock').text=='Retained excerpt'
    print('PASS: input click, empty validation, public access, UI rendering, analytics, RDF round-trip, generic indicators, shared publisher and provider resilience.')

if __name__=='__main__':test()
