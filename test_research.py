"""Regressions for natural-language topic discovery and provider retrieval failure."""
from unittest.mock import patch
import requests
from knowledge import Report,build,infer
from investigation import research_queries,relevance,reasoning_match,full_investigation,assessment,VERIFICATION,BACKGROUND
from case_context import topics
from sources import extract_local, tactic_supported

STORY='I received a challan in Karachi through sms alert with a link to pay it. Do authorities actually send it via sms? cuz i dont remember any reason my challan would be registered idk'

def test():
    for wording in (STORY,'Got a challan SMS in Karachi','A challen payment alert in Sindh','Karachi e-challan SMS','Parking fine ticket received in London','Traffic ticket payment'):
        assert 'traffic_fine' in topics(wording),wording
        q=research_queries(extract_local(Report('C01','Case',wording)),'',True)
        assert any('traffic' in x or 'challan' in x for x,_ in q),q
        assert not any('SMS suspicious messages scam warning' in x for x,_ in q)
    assert 'traffic_fine' not in topics('tax payment notice and challan')
    assert not tactic_supported('crypto_casino','giveaway')
    generic=Report('R01','SMS scams','FBI warning about parcel delivery SMS phishing.','https://www.fbi.gov/scams/example')
    official=Report('R02','Karachi police e-challan warning','Karachi police warn against fake challan payment links via SMS.','https://karachipolice.gov.pk/public-announcement/example')
    events=[]
    sent=[]
    def summarize(key,model,case,finding,reports,**kw):
        sent.extend(reports)
        assert kw['verification_ids']
        assert finding['public_matches']==0
        return {'summary':'Verify independently.','sources':[reports[0].id]}
    def search_again(query,*a,**kw):
        if query=='Karachi challan SMS fake police': return [official]
        return [generic]
    def run(searcher,reader):
        with patch('investigation.search',side_effect=searcher),patch('investigation.read_public_source',side_effect=reader),patch('investigation.extract_ai',side_effect=lambda rows,*a,**k:[extract_local(r) for r in rows]),patch('investigation.plan_research',return_value={}),patch('investigation.interpretation',side_effect=summarize):
            return full_investigation(STORY,'','mock','mock','model','','','model',[],lambda m,source=None,stage=None:events.append(m))
    rows,rep,queries,warnings,note=run(search_again,lambda r,*a:r)
    assert 'Karachi challan SMS fake police' in queries
    assert any(relevance(rows[0],r)==VERIFICATION for r in rows[1:])
    assert any(relevance(rows[0],r)==BACKGROUND for r in rows[1:])
    assert not any(reasoning_match(rows[0],r) for r in rows[1:])
    assert note['sources'] and sent
    # Search outage: reference URL must be fetched and contain actual evidence.
    def failed(*a,**kw): raise requests.Timeout()
    def reader(r,*a):
        if 'karachipolice.gov.pk' in r.source:
            r.text='Karachi police warn of fake e-challan SMS and payment links.'
            r.source_kind='Article passage · public reference'
        return r
    rows,rep,queries,warnings,note=run(failed,reader)
    assert any(relevance(rows[0],r)==VERIFICATION for r in rows[1:])
    assert all(r.text for r in rows)
    assert assessment(infer(build([rows[0]],case_id='C01'))[0],'C01')['status']=='Unresolved'
    # All providers unavailable: never invent evidence.
    with patch('investigation.search',side_effect=failed),patch('investigation.read_public_source',side_effect=failed):
        from investigation import investigate
        rows,rep,queries,warnings=investigate(STORY,fire_key='mock',research=True,community=True)
        assert len(rows)==1 and any('No subject-specific' in w for w in warnings)
    case=extract_local(Report('C01','Submitted evidence',STORY))
    for key in ('mock',''):
        with patch('investigation.investigate',return_value=([case,official,generic],None,[],[])),patch('investigation.interpretation',side_effect=failed):
            rows,rep,queries,warnings,note=full_investigation(STORY,'','mock',key,'model','','','model',[],lambda *a,**kw:None)
        assert note['local'] and note['sources']==[official.id]
        assert official.text in note['signals'][0]
        assert generic.id not in note['sources'] and 'parcel delivery' not in note['summary']
        assert 'insufficient' in note['summary'] and 'traffic e-challan' in note['summary']
        if key: assert any('AI explanation unavailable' in w for w in warnings)
    # A readable text submission survives an unusable screenshot; image-only does not.
    from investigation import investigate
    with patch('investigation.transcribe',side_effect=ValueError('unreadable')):
        rows,_,_,warnings=investigate(STORY,images=[('image/png',b'x')])
        assert rows[0].source_kind=='Submitted text' and any('Screenshot could not be read' in w for w in warnings)
        try: investigate('',images=[('image/png',b'x')])
        except ValueError: pass
        else: raise AssertionError('Unreadable image must not become evidence')
    # Recover a second dated article from a publisher already read; do not change its excerpt.
    from sources import search as public_search
    with patch('sources.requests.post') as post:
        post.return_value.json.return_value={'success':True,'data':{'news':[{'url':'https://www.ftc.gov/advisory','description':'Public advice','date':'unknown','published_at':'2025-10-02'}]}}
        assert public_search('test','mock')[0].published=='2025-10-02'
    first=Report('R01','First police advisory','Karachi police warn about fake challan SMS.','https://karachipolice.gov.pk/public-announcement/one')
    second=Report('R02','Second police advisory','Karachi police warn about fraudulent challan SMS.','https://karachipolice.gov.pk/public-announcement/two')
    def date_reader(r,*args):
        r.published='2025-10-02' if r.source.endswith('/one') else '2025-11-26'
        r.date_origin='Article header date'
        r.text+=' Additional publication text.'
        return r
    with patch('investigation.search',return_value=[first,second]),patch('investigation.read_public_source',side_effect=date_reader):
        rows,_,_,_=investigate(STORY,fire_key='mock',research=True,community=True)
    assert {r.published for r in rows[1:]}=={'2025-10-02','2025-11-26'}
    assert rows[2].text==second.text and rows[2].date_origin=='Article header date'
    assert not any(reasoning_match(rows[0],r) for r in rows[1:])
    print('PASS: actual challan wording, variants, search retry, live-reference recovery, no invented evidence, contextual separation.')

if __name__=='__main__': test()
