"""Streamlit presentation layer. The domain and research modules are framework independent."""
from pathlib import Path
from html import escape
from itertools import combinations
import streamlit as st
import time
from datetime import datetime, timezone
from knowledge import N, RULES, build, infer, demo, explain, add_verification_context
from investigation import full_investigation, assessment, local_explanation, relevance, reasoning_match, VERIFICATION, is_generic_domain
from case_context import topics, TOPIC_TERMS, public_anchors
from ui.rule_notation import RULE_NOTATION, WARNING_PAIRS, warning_formula
from ui.graph import draw, label, COLORS
from ai_client import check_connection
from ui.evidence import show_source
from ui.timeline import render_timeline
from ui.progress import InvestigationActivity, run_investigation
from sources import source_link
from ui.admin import render as admin_login, authorized, investigation_slots

HERE=Path(__file__).resolve().parent
LOGO=HERE/'assets'/'redthread.svg'

def header():
    st.markdown('<style>'+ (HERE/'styles.css').read_text()+'</style>',unsafe_allow_html=True)
    st.sidebar.image(str(LOGO),width=170)
    st.sidebar.caption('Investigation workspace')
    st.title('Investigate a suspicious message')
    st.caption('Submit what you received. RedThread analyzes the evidence, researches public sources and explains its findings.')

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
    return fire,gem,model,vt,second,second_model

def intake(fire,gem,model,vt,second,second_model):
    if not gem and second:
        gem,model,second,second_model=second,second_model,'',model
    if not gem: st.caption('AI is temporarily unavailable. Local screenshot text and text analysis remain available.')
    with st.container(border=True):
        story=st.text_area('What happened?',height=115,key='case_story',placeholder='Is this message real? I received this offer from a friend…')
        images=st.file_uploader('Attach screenshots (optional)',type=['png','jpg','jpeg','webp'],accept_multiple_files=True,help='Up to three PNG, JPG or WebP files, 3 MB each.')
        domain=st.text_input('Website to investigate (optional)',placeholder='example.com',help='A public business website, not a private account or private URL.')
        if gem:
            st.caption('Investigate sends the submitted text and attachments to APINex for AI analysis. Redact private names, faces, contact details, account numbers and verification codes first. Firecrawl searches public sources; a single public website identified in the evidence may also be checked with VirusTotal.')
        # Validate on click because text widgets commit on blur.
        clicked=st.button('Investigate',type='primary',use_container_width=True,key='investigate')
    activity=None
    if clicked:
        if not (story.strip() or domain.strip() or images):
            st.warning('Describe the incident, attach a screenshot, or supply a public website.')
            return st.session_state.get('result'),None
        if len(images)>3 or any(im.size>3*1024*1024 for im in images):
            st.warning('Upload up to three images, each no larger than 3 MB.')
            return st.session_state.get('result'),None
        if not authorized() and time.monotonic()-st.session_state.get('_last_investigation',-1e9)<20:
            st.info('Please wait a moment before starting another investigation.')
            return st.session_state.get('result'),None
        slots=investigation_slots()
        if not slots.acquire(blocking=False):
            st.info('RedThread is processing other investigations. Try again shortly.')
            return st.session_state.get('result'),None
        st.session_state['_last_investigation']=time.monotonic()
        st.session_state.pop('result',None)
        try:
            activity=InvestigationActivity()
            payload=[(im.type,im.getvalue()) for im in images]
            result=run_investigation(full_investigation,(story,domain,fire,gem,model,
                            vt,second,second_model,payload),activity)
            st.session_state.result=result
            st.session_state.case_revision=st.session_state.get('case_revision',0)+1
        except ValueError as exc:
            if activity: activity.fail()
            st.error(str(exc))
            activity=None
        except Exception:
            if activity: activity.fail()
            st.error('Investigation could not finish. Please try again.')
            activity=None
        finally:
            slots.release()
    return st.session_state.get('result'),activity


def render():
    st.set_page_config(page_title='RedThread',layout='wide',initial_sidebar_state='expanded')
    header()
    with st.sidebar:
        mode=st.radio('Workspace',['Investigation','Example case'],label_visibility='collapsed')
    fire,gem,model,vt,second,second_model=provider_settings()
    with st.sidebar:
        st.divider()
        st.caption('Public reports and extracted claims are not proof. RedThread does not identify or track private individuals.')
    activity=None
    if mode=='Investigation':
        result,activity=intake(fire,gem,model,vt,second,second_model)
        if result is None:
            st.divider()
            st.subheader('Investigation results')
            st.caption('Submit evidence to build a case graph. Upload a screenshot or describe the incident to start. The example case includes a ready-to-explore graph.')
            return
        reports,rep,queries,warnings,note=result if len(result)==5 else (*result,'')
        case_id='C01'; key='case'+str(st.session_state.get('case_revision',0))
        for message in warnings: st.warning(message)
        if queries:
            with st.expander('Public research queries'):
                for query in queries: st.text(query)
        if not queries: st.caption('No public search was performed for this case.')
        elif len(reports)==1: st.caption('No usable public report excerpts were returned. This does not establish safety.')
    else:
        reports=demo(); rep=None; note=''; case_id='R01'; key='example'
        st.caption('Example case · synthetic incident reports and reserved .example domains. No live research.')
    with st.expander('Advanced evidence review and KRR controls',expanded=False):
        other=[r.id for r in reports if r.id!=case_id]
        case=next(r for r in reports if r.id==case_id)
        default_ids=other if mode=='Example case' else [r.id for r in reports if r.id!=case_id and reasoning_match(case,r)]
        titles={r.id:r.id+' · '+r.title[:38] for r in reports}
        excluded=st.multiselect('Exclude automatically matched reports',default_ids,default=[],key=key+'excluded',format_func=lambda x:titles[x])
        added=st.multiselect('Include additional verification or background reports',[x for x in other if x not in default_ids],default=[],key=key+'added',format_func=lambda x:titles[x])
        ids=[x for x in other if (x in default_ids and x not in excluded) or x in added]
        st.caption(f'{len(ids)} reports selected for reasoning.')
        active=[r for r in reports if r.id==case_id or r.id in ids]
        domains=sorted({d for r in active for d in r.domains if not is_generic_domain(d)})
        reviewed=st.multiselect('Confirm case-specific domains',domains,default=['work-offer.example'] if mode=='Example case' and 'work-offer.example' in domains else [],key=key+'domains'+','.join(ids),help='Review original excerpts. Generic platform names and unrelated mentions do not count.')
        pairs=list(combinations([r.id for r in active],2))
        independent=st.multiselect('Confirm independent source pairs',pairs,default=[('R01','R02')] if mode=='Example case' and ('R01','R02') in pairs else [],key=key+'pairs'+','.join(ids),format_func=lambda x:' / '.join(x),help='Only confirm after checking that the reports are independently sourced. Separate URLs alone are insufficient.')
        filters=st.multiselect('Visible node types (reports include source links)',list(COLORS),default=['Report','Tactic','Domain','Platform','Campaign'],key=key+'filters')
        inferred=st.toggle('Show inferred relationships',True,key=key+'inferred')
    verification=[r for r in reports if r.id!=case_id and relevance(case,r)==VERIFICATION and r.id not in ids] if mode=='Investigation' else []
    background=[r for r in reports if r.id!=case_id and r.id not in ids and r not in verification]
    blocked={d for d in case.domains if not is_generic_domain(d)}
    if rep: blocked.add(rep['domain'])
    base=build(active,reviewed,independent,case_id=case_id,reputation=rep)
    add_verification_context(base,case_id,verification)
    add_verification_context(base,case_id,background,background=True)
    try:
        graph,derived=infer(base); finding=assessment(graph,case_id)
    except Exception:
        if activity: activity.fail()
        st.error('The evidence was collected, but logical inference could not finish. Adjust the selected evidence and retry.')
        return
    if activity: activity.finish()
    associations=list(graph.subject_objects(N.possibleAssociation))
    st.divider()
    st.subheader('Investigation findings')
    if mode=='Investigation':
        subjects=[TOPIC_TERMS[t] for t in topics(case.text)]
        if subjects: st.caption('Research context: '+ ' · '.join(subjects))
        elif len(public_anchors(case.text))>=2: st.caption('Exploratory research context: '+' · '.join(public_anchors(case.text)[:4])+' (not a known scam classification)')
        if not ids and verification: st.caption('Relevant verification sources were found. They provide context, not proof of a matching scam pattern.')
        if not ids and not verification and len(reports)>1: st.caption('Only background sources were recovered; they do not verify the submitted scenario.')
    st.markdown('**'+finding['status']+'**')
    if mode=='Investigation' and 'Screenshot evidence (machine-read; verify against original):' in case.text:
        with st.expander('What RedThread read from your screenshot',expanded=False):
            st.text(case.text.split('Screenshot evidence (machine-read; verify against original):',1)[1].strip())
    with st.container(border=True):
        st.markdown('#### Assessment')
        if mode=='Investigation':
            if not isinstance(note,dict) or note.get('local') or set(ids)!=set(default_ids) or reviewed or independent:
                note=local_explanation(case,finding,[r for r in active if r.id!=case_id],verification)
            if note.get('local'): st.caption('Local evidence-based assessment · no AI-generated claims')
            def paragraph(value):
                st.markdown('<div class="rt-answer-text">'+escape(value)+'</div>',unsafe_allow_html=True)
            paragraph(note['summary'])
            if note.get('signals'):
                st.markdown('**Retrieved source excerpts**' if note.get('local') else '**Evidence and warning signs**')
                for item in note['signals']: paragraph('• '+item)
            if note.get('unknown'):
                st.markdown('**What remains uncertain**')
                paragraph(note['unknown'])
            if note.get('sources'):
                refs={r.id:r for r in active+verification}
                st.markdown('**Supporting sources**')
                for sid in note['sources']:
                    if sid in refs:
                        r=refs[sid]
                        if source_link(r.source,blocked): st.link_button(sid+' · '+r.title[:95],r.source)
                        else: st.text(sid+' · '+r.title)
            if note.get('steps'):
                st.markdown('**What to do now**')
                for i,item in enumerate(note['steps'],1): paragraph(str(i)+'. '+item)
        else:
            st.write(finding['action'])
            for p in finding['patterns']: st.text(p)
        if mode=='Investigation' and (not queries or len(reports)==1):
            st.caption('No public research results were obtained. This assessment is limited to submitted evidence.')

    if verification:
        with st.expander(f'Topic verification sources ({len(verification)})',expanded=not bool(default_ids)):
            st.caption('These sources address the subject or official procedure. They are not included in the default scam-pattern inference.')
            for r in verification:
                if source_link(r.source,blocked): st.link_button('Verify '+r.id+' · '+r.title[:95],r.source)
                else: st.text(r.id+' · '+r.title)
            st.caption('Additional excerpts and source navigation are available in Sources below.')
    st.markdown('#### Evidence and knowledge summary')
    a,b,c,d=st.columns(4)
    a.metric('Reports collected',len(other),help='Public reports retrieved, excluding your submitted case; synthetic reports in Example case.')
    b.metric('Verification sources',len(verification),help='Relevant context and official guidance, not premises of scam-pattern inference.')
    c.metric('Reasoning reports',len(ids),help='Reports currently selected for formal reasoning, excluding the submitted case.')
    d.metric('Background reports',len(background),help='Retrieved but excluded from the current reasoning and verification sets.')
    st.caption('Collected reports = verification + reasoning + background. The knowledge base also contains your submitted evidence.')
    st.markdown('#### Formal reasoning results')
    a,b,c,d=st.columns(4)
    a.metric('Asserted RDF triples',len(base),help='Knowledge graph statements before inference, including evidence and source provenance.')
    b.metric('Derived facts',len(derived),help='New RDF triples actually produced by the inference rules.')
    c.metric('Pattern matches',finding['public_matches'],help='Public reports linked to your case by a shared tactic (R6).')
    d.metric('Brand + tactic matches',finding['brand_pattern_matches'],help='Public reports sharing both a brand and a tactic with your case (R11).')
    if not derived:
        st.caption('No new facts were derived under the current rules. The asserted knowledge and verification sources remain available; zero does not mean the case is safe.')
    else:
        st.caption(f"{len(finding['patterns'])} combined warning pattern(s) in the submitted case. Derived facts include relationships and recommendations, not a fraud probability.")
    overview,activity_tab=st.tabs(['Relationship graph','Activity analytics'])
    with overview:
        st.caption(f'{len(ids)} selected for reasoning · {len(verification)} verification · {len(background)} background / excluded. All reports remain visible when the Report filter is enabled.')
        draw(graph,reports,case_id,filters,inferred)
        st.caption('Select a node to inspect its source. Search and press Enter. Drag to explore; pause motion for a stable view. Solid coral links indicate selection for reasoning, not a finding of fraud. Teal and gray dotted links indicate verification and background; violet dashed links are inferred.')
    with activity_tab:
        render_timeline(reports,case_id,ids,rep,verification_ids={r.id for r in verification})
    with st.container():
        st.markdown('#### Assessment details')
        for p in finding['patterns']: st.text(p)
        if not finding['patterns']: st.caption('No configured combined warning pattern was established from the submitted evidence.')
        st.caption('Rule-based precaution, not a probability or a finding of fraud. An unresolved case is not necessarily safe.')
        with st.expander('Recommended next steps',expanded=True):
            for i,step in enumerate(finding['next_steps'],1): st.write(str(i)+'. '+step)
        st.divider()
        st.caption(f'{len(associations)} reviewed association lead(s) · {len(base)} asserted RDF triples')
        if rep:
            st.markdown('##### Domain reputation')
            st.text(rep['domain'])
            st.write(f"{rep['malicious']} malicious / {rep['suspicious']} suspicious detections")
            st.caption(f"{rep['harmless']} harmless / {rep['undetected']} undetected. Vendor signals are not a scam probability.")
            if not rep['malicious'] and not rep['suspicious']:
                st.info('No engines flagged this domain in the available report. This does not establish that the offer or website is legitimate.')
            stamp=rep.get('last_analysis_date')
            if isinstance(stamp,(int,float)):
                try: st.caption('Last vendor analysis: '+datetime.fromtimestamp(stamp,timezone.utc).strftime('%d %b %Y, %H:%M UTC'))
                except (ValueError,OSError,OverflowError): pass
            if rep['reputation'] is not None: st.caption('VirusTotal community reputation: '+str(rep['reputation']))
        else: st.caption('No domain reputation result. If several website spellings were detected, enter the exact destination above and investigate again.')
    evidence,findings,rules,triples=st.tabs(['Sources','Why these connections?','Reasoning rules','Knowledge base'])
    with evidence:
        st.caption('Results are labeled as search excerpts or selected passages read from public articles. Exact phrases support candidate facts; their meaning and source independence still require review.')
        for r in reports:
            tag='Submitted evidence' if r.id==case_id else 'Selected for reasoning' if r.id in ids else 'Topic verification' if r in verification else 'Background / excluded'
            with st.expander(r.title[:110]+' · '+tag,expanded=r.id==case_id):
                if r.id!=case_id: st.caption('Source reference: '+r.id)
                st.caption(r.method+' · '+r.source_kind)
                if r.source.startswith(('https://','http://')):
                    show_source(r,blocked)
                else: st.text(r.text)
                for name in ('tactics','domains','platforms','campaigns'):
                    values=getattr(r,name)
                    if values: st.dataframe([{'Type':name.title(),'Entity':k,'Evidence':v} for k,v in values.items()],hide_index=True,use_container_width=True)
    with findings:
        st.caption('Derived facts include report-to-report similarities and recommendations, not a count of incidents.')
        if not associations: st.caption('No reviewed association under current rules. Similarity alone is insufficient.')
        for x,y in associations:
            st.text(label(graph,x)+' / '+label(graph,y)); st.json(explain(graph,x,y))
        if derived:
            st.dataframe([{'Subject':label(graph,x),'Relation':str(p).rsplit('/',1)[-1],'Object':label(graph,y),'Rule':rule} for (x,p,y),rule in sorted(derived.items(),key=lambda item:(case_id not in label(graph,item[0][0]) and case_id not in label(graph,item[0][2]),item[1],str(item[0])))],use_container_width=True,hide_index=True)
        else: st.info('No inferred relationships or recommendations were produced by the current rules. Asserted source connections are shown in the graph and Knowledge base.')
    with rules:
        st.markdown('#### Formal inference rules')
        st.caption('First-order predicate-logic schemas of the executable RDF/SPARQL rules. Forward chaining applies the rules until no new triples can be derived. Withdrawing evidence recomputes the closure.')
        st.markdown('**Notation**')
        st.markdown('∀ for all · ∃ there exists · ∧ AND · ∨ OR · → implies · > greater than. Variables a and b denote reports, d a domain, t a tactic, c a public brand, p a pattern, and m/s detection counts. LexBefore is lexical URI order (distinct, ordered pairs). Unary predicates abbreviate RDF properties with Boolean true.')
        st.caption('No logical negation (¬) or closed-world assumption is used: missing evidence does not imply falsehood. R1–R11 are rule identifiers, not risk ratings.')
        for title,rule in sorted(RULES.items(),key=lambda item:int(item[0].split(' · ')[0][1:])):
            code=title.split(' · ')[0]
            formulas,description=RULE_NOTATION[code]
            with st.container(border=True):
                st.markdown('**'+title+'**')
                for formula in formulas: st.latex(formula)
                st.write(description)
                if code=='R5':
                    with st.expander('Seven warning-pattern rules (expanded notation)'):
                        st.caption('Each named tactic T(x) abbreviates UsesTactic(x,t); each named conclusion P(x) abbreviates WarningPattern(x,p) with the corresponding configured label.')
                        for a,b,p in WARNING_PAIRS: st.latex(warning_formula(a,b,p))
                with st.expander('Executable SPARQL · '+code):
                    st.code('PREFIX rt: <https://redthread.example/ontology/>\n'+rule,language='sparql')
    with triples:
        st.download_button('Export RDF / Turtle',graph.serialize(format='turtle'),file_name='redthread.ttl',mime='text/turtle')
        st.dataframe([{'Subject':str(s),'Predicate':str(p),'Object':str(o),'Status':'Inferred' if (s,p,o) in derived else 'Asserted'} for s,p,o in sorted(graph,key=lambda t:tuple(map(str,t)))],hide_index=True,use_container_width=True)
