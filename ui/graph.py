"""Interactive evidence graph. This module only renders knowledge, never infers it."""
import base64
import html
import json
import math
from pathlib import Path
from urllib.parse import urlsplit
import streamlit.components.v1 as components
from pyvis.network import Network
from rdflib import RDF, RDFS, Literal
from knowledge import N, entity
from sources import source_link, report_destination
from knowledge import is_generic_domain
from ui.progress import PUBLISHERS

BRANDS={'Discord':('discord','5865F2'),'Reddit':('reddit','FF4500'),'WhatsApp':('whatsapp','25D366'),'Telegram':('telegram','26A5E4'),'Instagram':('instagram','E4405F'),'Facebook':('facebook','0866FF'),'VirusTotal':('virustotal','8A91F5'),'Trustpilot':('trustpilot','00B67A'),'YouTube':('youtube','FF3333'),'X':('x','E2E8F0'),'TikTok':('tiktok','ffffff')}
HOST_BRANDS={'discord.com':'Discord','reddit.com':'Reddit','whatsapp.com':'WhatsApp','telegram.org':'Telegram','t.me':'Telegram','instagram.com':'Instagram','facebook.com':'Facebook','virustotal.com':'VirusTotal','trustpilot.com':'Trustpilot','youtube.com':'YouTube','x.com':'X','tiktok.com':'TikTok','twitter.com':'X'}

def source_brand(host):
    host=(host or '').lower()
    return next((brand for domain,brand in HOST_BRANDS.items() if host==domain or host.endswith('.'+domain)), '')

def brand_url(name):
    b=BRANDS.get(name)
    host=next((d for d,n in HOST_BRANDS.items() if n==name),None)
    return 'https://www.google.com/s2/favicons?sz=64&domain='+host if b and host else None

REPORT_STYLES={'selected':('#ed8b8b','Selected for reasoning','Included in formal reasoning. Selection alone does not establish fraud.'),'verification':('#5cbfb1','Topic verification','Context only; not included in scam-pattern reasoning.'),'background':('#8593a6','Background / excluded','Retrieved or excluded; not included in formal reasoning.')}

def report_category(g,case,node):
    if node==case: return 'case'
    if (node,N.verificationSource,Literal(True)) in g: return 'verification'
    if (node,N.backgroundSource,Literal(True)) in g: return 'background'
    return 'selected'

COLORS={'Report':'#c5cbd4','Tactic':'#60c4a3','Domain':'#7aa8f0','Platform':'#e0b36a','Source':'#a6a3c9','Campaign':'#d4a8dc'}
SHAPES={
 'Report':'<rect x="10" y="7" width="20" height="26" rx="3"/><path d="M15 15h10M15 20h10M15 25h7"/>',
 'Tactic':'<path d="M20 7 33 31H7L20 7Z"/><path d="M20 15v7M20 26h.01"/>',
 'Domain':'<circle cx="20" cy="20" r="13"/><ellipse cx="20" cy="20" rx="6" ry="13"/><path d="M7 20h26"/>',
 'Platform':'<path d="M9 9h22v17H18l-9 6v-6H9z"/><path d="M15 16h10M15 20h7"/>',
 'Source':'<rect x="7" y="10" width="26" height="21" rx="3"/><path d="M12 15h16M12 20h6M21 20h7M12 25h16"/>',
 'Campaign':'<path d="M8 10h13l11 11-11 11L8 19z"/><circle cx="15" cy="16" r="2"/>',
 'Case':'<circle cx="20" cy="20" r="11"/><circle cx="20" cy="20" r="4"/><path d="M20 5v4M20 31v4M5 20h4M31 20h4"/>',
}
PLATFORM_SHAPES={
 'Telegram':'<path d="M7 18 32 8l-5 24-8-7-5 4 1-8 13-9-16 11z"/>',
 'WhatsApp':'<path d="M9 30 11 24a13 13 0 1 1 5 6z"/><path d="M15 14c1 7 5 11 11 12l2-4-5-3-2 2-4-4 1-2-3-4z"/>',
 'Reddit':'<ellipse cx="20" cy="23" rx="12" ry="9"/><path d="m20 14 2-7 7 2"/><circle cx="30" cy="9" r="2"/><path d="M16 25q4 4 8 0"/><circle cx="15" cy="21" r="1"/><circle cx="25" cy="21" r="1"/>',
 'Instagram':'<rect x="8" y="8" width="24" height="24" rx="7"/><circle cx="20" cy="20" r="6"/><circle cx="27" cy="13" r="1"/>',
 'Email':'<rect x="7" y="11" width="26" height="18" rx="3"/><path d="m7 12 13 10 13-10"/>',
}
def icon(kind,color,platform=''):
    shape=PLATFORM_SHAPES.get(platform,SHAPES[kind]) if kind=='Platform' else SHAPES[kind]
    svg=('<svg xmlns="http://www.w3.org/2000/svg" width="80" height="80" viewBox="0 0 80 80">'
         '<defs><linearGradient id="surface" x2="1" y2="1"><stop stop-color="#303b49"/><stop offset="1" stop-color="#161c25"/></linearGradient></defs>'
         '<circle cx="40" cy="40" r="38" fill="url(#surface)" stroke="'+color+'" stroke-opacity=".65" stroke-width="1.4"/>'
         '<circle cx="40" cy="40" r="32" fill="none" stroke="'+color+'" stroke-opacity=".12"/>'
         '<g transform="translate(12 12) scale(1.4)" fill="none" stroke="'+color+'" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">'+shape+'</g></svg>')
    return 'data:image/svg+xml;base64,'+base64.b64encode(svg.encode()).decode()

def label(g,node):
    return str(g.value(node,RDFS.label) or node)

def make_network(g,reports,case_id,filters,show_inferred):
    # The RDF graph is unchanged. The initial view intentionally hides redundant visual edges.
    net=Network(height='620px',width='100%',bgcolor='#111419',font_color='#d7dae0',directed=True,cdn_resources='in_line')
    case_node=entity('report',case_id)
    report_map={str(entity('report',r.id)):r for r in reports}
    case=next((r for r in reports if r.id==case_id),None)
    blocked={d for d in (case.domains if case else ()) if not is_generic_domain(d)}
    blocked.update(str(g.value(d,RDFS.label)) for d in g.objects(case_node,N.checkedDomain) if g.value(d,RDFS.label))
    meta={}; allowed=set()
    groups={typ:[n for n in sorted(g.subjects(RDF.type,N[typ]),key=str) if n!=case_node] for typ in filters}
    # Stable rings with spacing proportional to the number of visible entities.
    rings=[(['Report'],200),(['Tactic','Platform','Domain','Campaign'],350),(['Source'],500)]
    positions={case_node:(0,0)}
    previous=0
    for types,minimum in rings:
        nodes=[n for typ in types for n in groups.get(typ,[])]
        if not nodes: continue
        radius=max(minimum,previous+125,len(nodes)*145/(2*math.pi))
        previous=radius
        for i,n in enumerate(nodes):
            angle=2*math.pi*i/len(nodes)-math.pi/2
            positions[n]=(radius*math.cos(angle),radius*math.sin(angle))
    selected_types=list(dict.fromkeys(['Report']+list(filters)))
    for typ in selected_types:
        for node in sorted(g.subjects(RDF.type,N[typ]),key=str):
            focus=node==case_node
            if not focus and typ not in filters: continue
            if node in allowed: continue
            allowed.add(node); txt=label(g,node)
            category=report_category(g,case_node,node) if typ=='Report' else ''
            style=REPORT_STYLES.get(category)
            color='#ed7777' if focus else style[0] if style else COLORS[typ]
            kind='Case' if focus else typ
            r=report_map.get(str(node))
            publisher_reports=[q for q in reports if (entity('report',q.id),N.reportedBy,node) in g] if typ=='Source' else []
            source_report=r or (publisher_reports[0] if publisher_reports else None)
            url=source_report.source if source_report and source_report.source.startswith('https://') else ''
            host=urlsplit(url).hostname or ''
            brand=txt if typ=='Platform' else source_brand(host) if typ in ('Report','Source') and not focus else ''
            fallback=icon(kind,color,txt if typ=='Platform' else '')
            image=brand_url(brand) or fallback
            # Use recognized public publisher favicons, never an arbitrary suspect domain.
            if not brand and url and source_link(url,blocked):
                publisher=next((d for d in (*PUBLISHERS,'karachipolice.gov.pk','sindhpolice.gov.pk','geo.tv','ubl.com.pk') if host==d or host.endswith('.'+d)),None)
                if publisher: image='https://www.google.com/s2/favicons?sz=64&domain='+publisher
            related=[]
            if r: related=[{'id':r.id,'title':r.title,'url':url,'host':host,'kind':r.source_kind,'date':r.published,'date_origin':r.date_origin,
                            'direct':bool(url and source_link(url,blocked)),
                            'openable':bool(url and report_destination(url,blocked)),
                            'excerpt':r.text[:1900]}]
            else:
                for q in reports:
                    if any((entity('report',q.id),p,node) in g for p in (N.usesTactic,N.mentionsDomain,N.mentionsPlatform,N.mentionsBrand,N.reportedBy,N.checkedDomain)):
                        u=q.source if q.source.startswith('https://') else ''
                        if u: related.append({'id':q.id,'title':q.title,'url':u,'host':urlsplit(u).hostname or '',
                            'kind':q.source_kind,'date':q.published,'date_origin':q.date_origin,'direct':source_link(u,blocked),'openable':report_destination(u,blocked),'excerpt':q.text[:1900]})
            name='Your evidence' if focus else (r.title if typ=='Report' and r else txt.removeprefix('www.'))
            if len(name)>29: name=name[:26]+'…'
            meta[str(node)]={'title':r.title if r and not focus and typ=='Report' else txt,'type':'Submitted case' if focus else style[1] if style else typ,
                'description':r.text[:1900] if r else (str(len(publisher_reports))+' report(s) published at this source.' if publisher_reports else 'Related source evidence is listed below.'),
                'classification':style[2] if style else '', 'category':category,
                'source':host,'method':r.method if r else '', 'links':related,
                'facts':[label(g,o) for p in (N.usesTactic,N.mentionsPlatform,N.mentionsDomain,N.mentionsBrand) for o in g.objects(node,p)],
                'short':name,'image':image,'fallback':fallback,'color':color}
            x,y=positions.get(node,(0,0))
            net.add_node(str(node),label=name,shape='circularImage',image=image,brokenImage=fallback,
                         size=34 if focus else 26 if category=='selected' else 24 if category=='verification' else 21 if category=='background' else 21,borderWidth=2.5 if focus or style else 1.5,
                         color={'border':color,'background':'#1b222c','highlight':{'border':color,'background':'#263140'},
                                'hover':{'border':color,'background':'#263140'}},
                         title=html.escape(meta[str(node)]['title']),x=x,y=y,
                         fixed={'x':True,'y':True} if focus else False,physics=not focus,
                         font={'size':14 if focus else 12,'color':'#e4e7eb' if focus else '#c5ccd6','strokeWidth':4,'strokeColor':'#111419','face':'Arial'})
    asserted={N.usesTactic:'Tactic mentioned',N.mentionsDomain:'Domain mentioned',N.mentionsPlatform:'Platform mentioned',N.mentionsBrand:'Public brand mentioned',
              N.contextVerification:'Topic verification only (not a scam association)',N.retrievedReport:'Retrieved for this case (not evidence of association)',N.reportedBy:'Published by',N.checkedDomain:'Reputation lookup',N.independentOf:'Reviewed independence'}
    inferred={N.similarPattern:'Shared tactic',N.sharedIndicator:'Shared reviewed indicator',N.possibleAssociation:'Association lead',
              N.publicBrandPattern:'Same public brand and tactic',N.publicPatternMatch:'Public pattern match',N.publicDomainMatch:'Public domain mention'}
    for mapping,derived in [(asserted,False),(inferred,True)]:
        if derived and not show_inferred: continue
        for p,desc in mapping.items():
            for x,y in g.subject_objects(p):
                if x not in allowed or y not in allowed: continue
                strong=p==N.possibleAssociation
                context=p==N.contextVerification
                retrieval=p==N.retrievedReport or context
                selected=p==N.retrievedReport and report_category(g,case_node,y)=='selected'
                # Keep the original edges available, but hide non-case similarity links initially.
                secondary=(derived and not strong and (case_node not in (x,y) or p==N.similarPattern or (p==N.publicPatternMatch and (x,N.publicBrandPattern,y) in g))) or (not derived and not retrieval and case_node not in (x,y) and p not in (N.reportedBy,N.checkedDomain))
                net.add_edge(str(x),str(y),title='Selected for reasoning (not proof of fraud)' if selected else desc,dashes=[2,5] if retrieval and not selected else derived,
                    color={'color':'#b3a1ef' if derived else '#ed8b8b' if selected else '#5cbfb1' if context else '#8593a6' if retrieval else '#5a6878',
                           'highlight':'#e6b6b6','hover':'#c4cfdd','opacity':.85 if context or selected or strong else .58 if retrieval or derived else .38},
                    width=2 if context or selected or strong else 1.2,arrows={'to':{'enabled':False}},
                    hidden=secondary,secondary=secondary,derived=derived,physics=not secondary,
                    smooth={'enabled':True,'type':'continuous','roundness':.2})
    for node in sorted(allowed,key=str):
        if case_node not in allowed or node==case_node or (node,RDF.type,N.Report) not in g: continue
        if report_category(g,case_node,node)!='selected' or (case_node,N.retrievedReport,node) in g: continue
        net.add_edge(str(case_node),str(node),title='Selected for reasoning (not proof of fraud)',color={'color':'#ed8b8b','opacity':.85},width=2,arrows={'to':{'enabled':False}},smooth={'enabled':True,'type':'continuous','roundness':.2})
    net.set_options(json.dumps({'nodes':{'shapeProperties':{'useBorderWithImage':True}},
        'interaction':{'hover':True,'multiselect':True,'navigationButtons':False,'keyboard':{'enabled':True,'bindToWindow':False}},
        'physics':{'enabled':True,'solver':'barnesHut','barnesHut':{'gravitationalConstant':-4300,'centralGravity':.12,'springLength':165,'springConstant':.028,'damping':.45,'avoidOverlap':.8},'stabilization':{'enabled':True,'iterations':250,'fit':True},'minVelocity':.65,'maxVelocity':35},'edges':{'selectionWidth':1.5,'hoverWidth':1.5},
        'layout':{'improvedLayout':False,'randomSeed':42}}))
    return net,meta,case_node

def draw(g,reports,case_id,filters,show_inferred):
    net,meta,case_node=make_network(g,reports,case_id,filters,show_inferred)
    def script_json(obj):
        return json.dumps(obj,ensure_ascii=True).replace('<','\\u003c').replace('>','\\u003e').replace('&','\\u0026')
    template=(Path(__file__).parent/'graph_panel.html').read_text()
    panel=template.replace('__RT_CASE__',script_json(str(case_node))).replace('__RT_META__',script_json(meta))
    components.html(net.generate_html().replace('</body>',panel+'</body>'),height=760,scrolling=True)
