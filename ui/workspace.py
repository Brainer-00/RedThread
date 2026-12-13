"""Streamlit presentation layer. The domain and research modules are framework independent."""
from pathlib import Path
from itertools import combinations
from urllib.parse import urlsplit
import streamlit as st
from knowledge import N, RULES, build, infer, demo, explain
from investigation import investigate, transcribe, assessment
from ui.graph import draw, label, COLORS
from ai_client import DEFAULT_MODEL, check_connection, interpretation
from ui.evidence import show_source
from sources import source_link
from ui.admin import render as admin_login, authorized

HERE=Path(__file__).resolve().parent
LOGO=HERE/'assets'/'redthread.svg'

def header():
    st.markdown('<style>'+ (HERE/'styles.css').read_text()+'</style>',unsafe_allow_html=True)
    st.sidebar.image(str(LOGO),width=170)
    st.sidebar.caption('Investigation workspace')
    st.markdown('<div class="rt-header"><div><h1>RedThread</h1><p>Scam investigation &amp; evidence correlation</p></div><span>CASE WORKSPACE</span></div>',unsafe_allow_html=True)

def provider_settings():
    fire,gem,model,vt,second,second_model=admin_login()
    if authorized():
        with st.sidebar:
            with st.expander('Service status',expanded=False):
                for label,key in [('Firecrawl',fire),('APINex / primary',gem),('APINex / secondary',second),('VirusTotal',vt)]:
                    st.write(label+': '+('Configured' if key else 'Not configured'))
                st.caption('Primary: '+model)
                st.caption('Secondary: '+second_model)
                if st.button('Test AI connection',disabled=not bool(gem),use_container_width=True):
                    if not authorized(): st.stop()
                    try:
                        with st.spinner('Checking model access…'):
                            check_connection(gem,model)
                        st.success('Model responded successfully.')
                    except Exception:
                        st.error('Connection failed. Check server secrets, model ID and allowance.')
                if st.button('Test secondary AI',disabled=not bool(second),use_container_width=True):
                    if not authorized(): st.stop()
                    try:
                        check_connection(second,second_model)
                        st.success('Secondary model responded.')
                    except Exception: st.error('Secondary connection failed.')
    else:
        st.sidebar.caption('Local analysis and example cases are available without signing in.')
    return fire,gem,model,vt,second,second_model

def intake(fire,gem,model,vt,second,second_model):
    st.subheader('Submit evidence')
    st.caption('Describe what happened, paste an anonymized conversation, or attach screenshots. Redact names, contact details, account numbers, faces and verification codes before uploading.')
    if not authorized(): st.caption('Live research, AI and reputation checks require administrator access.')
    with st.expander('Attach screenshots',expanded=False):
        images=st.file_uploader('PNG, JPG or WebP · up to 3 images, 3 MB each',type=['png','jpg','jpeg','webp'],accept_multiple_files=True,disabled=not bool(gem))
        consent=st.checkbox('I have redacted the images and consent to sending them to the APINex gateway for transcription.')
        if st.button('Extract screenshot text',disabled=not (images and consent and gem),use_container_width=True):
            if not authorized(): st.stop()
            try:
                with st.spinner('Reading screenshots…'):
                    text=transcribe([(im.type,im.getvalue()) for im in images],gem,model,fallback=(second,second_model) if second else None)
                    st.session_state.case_story=(st.session_state.get('case_story','')+'\n\n'+text).strip()
                st.success('Text extracted. Review and correct it before submitting.')
            except (Exception) as exc:
                st.error(str(exc) if isinstance(exc,ValueError) else 'Screenshot extraction failed. Check APINex model access or paste the relevant text manually.')
        if not gem: st.caption('Screenshot transcription is available in administrator mode with APINex configured.')
    story=st.text_area('Incident description / reviewed screenshot text',height=145,key='case_story',placeholder='Example: I received a job offer on WhatsApp and was asked to pay a registration fee before starting.')
    domain=st.text_input('Public website to check (optional)',placeholder='example.com',help='Enter a public business website, not a person’s name, handle or private link.')
    c1,c2=st.columns(2)
    with c1:
        research=st.toggle('Research public reports',value=bool(fire),disabled=not bool(fire),key='research_admin' if authorized() else 'research_public',help='Only a generic scam topic and the explicitly supplied public domain are sent to Firecrawl.')
        reddit=st.toggle('Include Reddit discussions',value=bool(fire),disabled=not (research and fire),key='reddit_admin' if authorized() else 'reddit_public')
    with c2:
        ai=st.toggle('Use AI for evidence extraction',value=False,disabled=not bool(gem),key='ai_admin' if authorized() else 'ai_public',help='The redacted evidence text and public excerpts will be sent to APINex and its model provider if enabled.')
        reputation=st.toggle('Check domain reputation with VirusTotal',value=False,disabled=not bool(vt and domain.strip()),key='rep_admin' if authorized() else 'rep_public',help='Sends only the supplied public domain to VirusTotal.')
    if st.button('Investigate',type='primary',use_container_width=True):
        try:
            with st.status('Starting investigation',expanded=True) as activity:
                found=st.empty()
                discovered=[]
                def progress(message,source=None):
                    activity.update(label=message)
                    if source:
                        discovered.append(source)
                        with found.container():
                            st.caption(str(len(discovered))+' source results found so far')
                            for row in discovered[-6:]:
                                st.text((urlsplit(row.source).hostname or 'Public source')+' / '+row.title[:100])
                    else: st.caption(message)
                live=authorized()
                result=investigate(story,domain,fire if live else '',gem if live and ai else '',model,bool(live and fire and research),bool(live and fire and reddit),vt if live and reputation else '',second if live and ai else '',second_model,progress)
                activity.update(label='Evidence collected · building knowledge graph',state='complete',expanded=False)
            st.session_state.result=result
            st.session_state.pop('ai_notes',None)
            st.session_state.case_revision=st.session_state.get('case_revision',0)+1
        except ValueError as exc: st.error(str(exc))
        except Exception: st.error('Investigation could not finish. Check the service settings and try again.')
    return st.session_state.get('result')

def render():
    st.set_page_config(page_title='RedThread',layout='wide',initial_sidebar_state='expanded')
    header()
    with st.sidebar:
        mode=st.radio('Workspace',['Investigation','Example case'],label_visibility='collapsed')
    fire,gem,model,vt,second,second_model=provider_settings()
    with st.sidebar:
        st.divider()
        st.caption('Public reports and extracted claims are not proof. RedThread does not identify or track private individuals.')
    if mode=='Investigation':
        result=intake(fire,gem,model,vt,second,second_model)
        if result is None:
            st.divider()
            st.subheader('Investigation results')
            st.caption('Submit evidence to build a case graph. No API keys are required for local text analysis. The example case includes a ready-to-explore graph.')
            return
        reports,rep,queries,warnings=result
        case_id='C01'; key='case'+str(st.session_state.get('case_revision',0))
        for message in warnings: st.warning(message)
        if queries:
            with st.expander('Public research queries'):
                for query in queries: st.text(query)
        if not queries: st.caption('Local evidence analysis only; public research was not requested.')
        elif len(reports)==1: st.caption('No usable public report excerpts were returned. This does not establish safety.')
    else:
        reports=demo(); rep=None; case_id='R01'; key='example'
        st.caption('Example case · synthetic incident reports and reserved .example domains. No live research.')
    with st.expander('Evidence review and graph controls',expanded=False):
        other=[r.id for r in reports if r.id!=case_id]
        ids=st.multiselect('Included public / example reports',other,default=other,key=key+'ids')
        active=[r for r in reports if r.id==case_id or r.id in ids]
        domains=sorted({d for r in active for d in r.domains})
        reviewed=st.multiselect('Confirm case-specific domains',domains,default=['work-offer.example'] if mode=='Example case' else [],key=key+'domains',help='Review original excerpts. Generic platform names and unrelated mentions do not count.')
        pairs=list(combinations([r.id for r in active],2))
        independent=st.multiselect('Confirm independent source pairs',pairs,default=[('R01','R02')] if mode=='Example case' and ('R01','R02') in pairs else [],key=key+'pairs',format_func=lambda x:' / '.join(x),help='Only confirm after checking that the reports are independently sourced. Separate URLs alone are insufficient.')
        filters=st.multiselect('Visible node types',list(COLORS),default=list(COLORS),key=key+'filters')
        inferred=st.toggle('Show inferred relationships',True,key=key+'inferred')
    base=build(active,reviewed,independent,case_id=case_id,reputation=rep)
    graph,derived=infer(base); finding=assessment(graph,case_id)
    associations=list(graph.subject_objects(N.possibleAssociation))
    st.divider()
    st.subheader('Case analysis')
    graphcol,details=st.columns([2.25,1],gap='medium')
    with graphcol:
        draw(graph,active,case_id,filters,inferred)
        st.caption('Outlined nodes = entities. Solid lines = asserted facts. Dashed lines = inferred relationships. Select nodes to inspect evidence.')
    with details:
        st.markdown('##### Assessment')
        st.markdown('**'+finding['status']+'**')
        st.write(finding['action'])
        for p in finding['patterns']: st.text(p)
        st.caption('Rule-based precaution, not a probability or a finding of fraud. An unresolved case is not necessarily safe.')
        with st.expander('Recommended next steps',expanded=True):
            for i,step in enumerate(finding['next_steps'],1): st.write(str(i)+'. '+step)
        st.divider()
        c1,c2=st.columns(2)
        c1.metric('Reports',len(active)); c2.metric('Derived facts',len(derived))
        c1.metric('Public pattern matches',finding['public_matches']); c2.metric('Domain mentions',finding['domain_matches'])
        st.caption(f'{len(associations)} reviewed association lead(s) · {len(base)} asserted RDF triples')
        if rep:
            st.markdown('##### Domain reputation')
            st.text(rep['domain'])
            st.write(f"{rep['malicious']} malicious / {rep['suspicious']} suspicious detections")
            st.caption(f"{rep['harmless']} harmless / {rep['undetected']} undetected. Vendor signals are not a scam probability.")
            if rep['reputation'] is not None: st.caption('VirusTotal community reputation: '+str(rep['reputation']))
        else: st.caption('No domain reputation report available.')
        if mode=='Investigation' and authorized():
            st.divider()
            st.markdown('##### AI interpretation')
            st.caption('Optional interpretation of the current evidence. Redacted case text and selected public passages will be sent to APINex. This does not alter rule results.')
            note_key=(key,tuple(sorted(r.id for r in active)),tuple(sorted(reviewed)),tuple(sorted(independent)))
            if st.button('Explain evidence',disabled=not bool(gem),use_container_width=True):
                if not authorized(): st.stop()
                try:
                    with st.spinner('Preparing interpretation…'):
                        note=interpretation(second or gem,second_model if second else model,next(r for r in active if r.id==case_id),finding,active,fallback=(gem,model) if second and gem else None)
                    st.session_state.ai_notes=(note_key,note)
                except Exception: st.error('AI interpretation unavailable. The rule assessment remains valid.')
            saved=st.session_state.get('ai_notes')
            if saved and saved[0]==note_key: st.text(saved[1])
    evidence,findings,rules,triples=st.tabs(['Source evidence','Inferred relationships','Logic rules','Knowledge base'])
    with evidence:
        st.caption('Results are labeled as search excerpts or selected passages read from public articles. Exact phrases support candidate facts; their meaning and source independence still require review.')
        for r in active:
            with st.expander(r.id+' / '+r.title[:100],expanded=r.id==case_id):
                st.caption(r.method)
                if r.source.startswith(('https://','http://')):
                    blocked=next((set(x.domains) for x in active if x.id==case_id),set())-{'discord.com','reddit.com','instagram.com','facebook.com','whatsapp.com','youtube.com'}
                    show_source(r,blocked)
                else: st.text(r.text)
                for name in ('tactics','domains','platforms'):
                    values=getattr(r,name)
                    if values: st.dataframe([{'Type':name.title(),'Entity':k,'Evidence':v} for k,v in values.items()],hide_index=True,use_container_width=True)
    with findings:
        if not associations: st.caption('No reviewed association under current rules. Similarity alone is insufficient.')
        for x,y in associations:
            st.text(label(graph,x)+' / '+label(graph,y)); st.json(explain(graph,x,y))
        st.dataframe([{'Subject':label(graph,x),'Relation':str(p).rsplit('/',1)[-1],'Object':label(graph,y),'Rule':rule} for (x,p,y),rule in derived.items()],use_container_width=True,hide_index=True)
    with rules:
        st.caption('SPARQL CONSTRUCT rules apply to the RDF graph until no new facts can be derived. Withdrawing evidence recomputes the closure.')
        for title,rule in RULES.items():
            st.markdown('**'+title+'**')
            st.code('PREFIX rt: <https://redthread.example/ontology/>\n'+rule,language='sparql')
    with triples:
        st.download_button('Export RDF / Turtle',graph.serialize(format='turtle'),file_name='redthread.ttl',mime='text/turtle')
        st.dataframe([{'Subject':str(s),'Predicate':str(p),'Object':str(o),'Status':'Inferred' if (s,p,o) in derived else 'Asserted'} for s,p,o in sorted(graph,key=lambda t:tuple(map(str,t)))],hide_index=True,use_container_width=True)
