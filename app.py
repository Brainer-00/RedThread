import html
from itertools import combinations
import os
import re
import streamlit as st
import streamlit.components.v1 as components
from pyvis.network import Network
from rdflib import RDF, RDFS
from knowledge import N, RULES, Report, build, infer, demo, explain
from sources import search, extract_ai, extract_local

st.set_page_config(page_title='NEXUS | Cyber Intelligence', page_icon='◈', layout='wide')
st.markdown('''<style>
.block-container{padding-top:2rem;max-width:1600px} [data-testid=stMetric]{background:#151f30;border:1px solid #29364c;border-radius:12px;padding:16px} h1{letter-spacing:.18em} [data-testid=stSidebar]{border-right:1px solid #29364c}
</style>''', unsafe_allow_html=True)

def secret(name):
    try: return st.secrets.get(name, os.environ.get(name,''))
    except Exception: return os.environ.get(name,'')

with st.sidebar:
    st.markdown('### ◈ NEXUS / INTELLIGENCE')
    mode=st.radio('Collection mode',['Demo dataset','Live public search','Paste reports'])
    if mode=='Live public search':
        fire=st.text_input('Firecrawl API key (optional for keyless access)',type='password',placeholder='Leave blank for keyless or server configuration')
        gem=st.text_input('Gemini API key (optional)',type='password',placeholder='Optional: enables AI extraction')
        model=st.text_input('Gemini model',value=secret('GEMINI_MODEL') or 'gemini-3.8-flash')
        reddit=st.checkbox('Publicly indexed Reddit results only')
        query=st.text_input('Scam topic','Online job scams in Pakistan')
        if st.button('Run investigation',type='primary',use_container_width=True):
            try:
                with st.spinner('Collecting public reports…'):
                    rows=search(query,fire or secret('FIRECRAWL_API_KEY'),reddit)
                    if not rows: st.warning('No usable excerpts returned. Try another query.'); st.session_state.live=[]
                    else:
                        if (gem or secret('GEMINI_API_KEY')) and re.fullmatch(r'[a-zA-Z0-9._-]+',model):
                            try: rows=extract_ai(rows,gem or secret('GEMINI_API_KEY'),model)
                            except Exception: st.warning('AI extraction failed; using local keyword extraction.'); rows=[extract_local(r) for r in rows]
                        else: rows=[extract_local(r) for r in rows]
                        st.session_state.live=rows
                    st.session_state.run=st.session_state.get('run',0)+1
            except Exception as exc: st.error(f'Collection failed ({type(exc).__name__}). Check API access or use demo mode.')
    if mode=='Paste reports':
        text=st.text_area('Reports, separated by a blank line',height=200,help='Use anonymized reports; no personal information or private messages.')
        if st.button('Analyze pasted reports',type='primary',use_container_width=True):
            st.session_state.pasted=[extract_local(Report(f'R{i+1:02}',f'Submitted report {i+1}',t.strip()[:2500])) for i,t in enumerate([t for t in text.split('\n\n') if t.strip()][:8])]
            st.session_state.run=st.session_state.get('run',0)+1
    st.caption('No private account access. Association is a lead, not proof of wrongdoing.')

reports=demo() if mode=='Demo dataset' else st.session_state.get('live' if mode=='Live public search' else 'pasted',[])
st.title('N E X U S')
st.caption('CYBER THREAT INTELLIGENCE  /  KNOWLEDGE GRAPH  /  SYMBOLIC REASONING')
if mode=='Demo dataset': st.info('Synthetic training scenario. All reports and .example domains are fictional.')
else: st.caption('Inputs are reported claims, not verified incidents. Review original evidence before drawing conclusions.')
if not reports:
    st.warning('Search, paste anonymized reports, or switch to Demo dataset.'); st.stop()
runkey=mode+str(st.session_state.get('run',0))
with st.sidebar:
    st.markdown('### Evidence controls')
    ids=st.multiselect('Included reports',[r.id for r in reports],default=[r.id for r in reports],key='ids'+runkey)
    active=[r for r in reports if r.id in ids]
    domains=sorted({d for r in reports for d in r.domains})
    reviewed=st.multiselect('Review case-specific domains',domains,default=['work-offer.example'] if mode=='Demo dataset' else [],key='domains'+runkey,help='Only select a domain after checking that the source specifically identifies it as relevant; generic platform names are not indicators.')
    pairs=list(combinations([r.id for r in reports],2))
    independent=st.multiselect('Confirm independently sourced report pairs',pairs,default=[('R01','R02')] if mode=='Demo dataset' else [],format_func=lambda p:' ↔ '.join(p),key='pairs'+runkey,help='Different URLs alone do not establish independence. Verify the original sources.')

base=build(active,reviewed,independent); graph,derived=infer(base)
associations=list(graph.subject_objects(N.possibleAssociation))
a,b,c,d=st.columns(4)
a.metric('Reports',len(active)); b.metric('Asserted RDF triples',len(base)); c.metric('Derived facts',len(derived)); d.metric('Association leads',len(associations))

def label(node): return str(graph.value(node,RDFS.label) or node)
COLORS={'Report':'#a78bfa','Tactic':'#38d9b1','Domain':'#60a5fa','Platform':'#fbbf64','Source':'#8494ae'}
with st.container():
    st.subheader('Intelligence graph')
    filters=st.multiselect('Visible entity types',list(COLORS),default=['Report','Tactic','Domain','Platform'])
    show_inferred=st.checkbox('Show inferred edges',True)
    net=Network(height='550px',width='100%',bgcolor='#0c1423',font_color='#d8e4f7',directed=True,cdn_resources='in_line')
    nodes=set()
    for typ in filters:
        for node in graph.subjects(RDF.type,N[typ]):
            if node in nodes: continue
            nodes.add(node); txt=label(node)
            net.add_node(str(node),label=txt[:44],title=html.escape(txt),color=COLORS[typ],size=22 if typ=='Report' else 15)
    edges={N.usesTactic:'uses tactic',N.mentionsDomain:'mentions',N.mentionsPlatform:'on platform',N.reportedBy:'source',N.independentOf:'independent'}
    inferred_edges={N.similarPattern:'similar pattern',N.sharedIndicator:'shared indicator',N.possibleAssociation:'possible association'}
    for pred,desc in edges.items():
        for x,y in graph.subject_objects(pred):
            if x in nodes and y in nodes: net.add_edge(str(x),str(y),title=desc,color='#485972',arrows='to')
    if show_inferred:
        for pred,desc in inferred_edges.items():
            for x,y in graph.subject_objects(pred):
                if x in nodes and y in nodes: net.add_edge(str(x),str(y),title=desc,label='ASSOCIATION' if pred==N.possibleAssociation else '',color='#fb7185' if pred==N.possibleAssociation else '#8b9aba',dashes=True,width=3 if pred==N.possibleAssociation else 1,smooth={'enabled':True,'type':'curvedCW','roundness':.18 if pred==N.possibleAssociation else .35})
    net.barnes_hut(gravity=-6500,central_gravity=.25,spring_length=155,spring_strength=.045,damping=.24)
    # Pyvis inline assets keep the demo independent of a CDN. Labels and tooltip values are escaped.
    # Pyvis uses Jinja tojson for script data, and HTML tooltip values are escaped above.
    components.html(net.generate_html(),height=570,scrolling=False)
    st.caption('Purple reports · blue domains · green tactics · amber platforms · solid = asserted · dashed = inferred. Drag or zoom to explore.')

findings,evidence,rules,triples=st.tabs(['Intelligence findings','Source evidence','Logic rules','Knowledge base'])
with findings:
    if not associations: st.info('No corroborated association under the current rules. Similarity alone is insufficient.')
    for x,y in associations:
        st.warning(f'{label(x)} ↔ {label(y)}'); st.json(explain(graph,x,y)); st.caption('R1 + R2 + reviewed independence → R3 → R4. Investigative lead only.')
    st.subheader('All inferred relationships')
    st.dataframe([{'Subject':label(x),'Relation':str(p).split('/')[-1],'Object':label(y),'Rule':rule} for (x,p,y),rule in derived.items()],use_container_width=True,hide_index=True)
with evidence:
    for r in active:
        with st.expander(f'{r.id} · {r.title}',expanded=False):
            st.caption(r.method); st.text(r.text)
            if r.source.startswith(('https://','http://')): st.text('Source: '+r.source)
            for kind in ('tactics','domains','platforms'):
                st.write(kind.title(),getattr(r,kind))
with rules:
    st.markdown('Rules are SPARQL CONSTRUCT graph patterns applied repeatedly until no new facts can be derived. Removing evidence recomputes the least fixed point from scratch.')
    for title,rule in RULES.items(): st.markdown('**'+title+'**'); st.code(rule,language='sparql')
with triples:
    st.download_button('Export RDF / Turtle',graph.serialize(format='turtle'),file_name='nexus.ttl',mime='text/turtle')
    st.dataframe([{'Subject':str(s),'Predicate':str(p),'Object':str(o),'Status':'Inferred' if (s,p,o) in derived else 'Asserted'} for s,p,o in sorted(graph,key=lambda t:tuple(map(str,t)))],use_container_width=True,hide_index=True)
