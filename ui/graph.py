"""Interactive evidence graph. This module only renders knowledge, never infers it."""
import base64
import html
import json
import math
from pathlib import Path
from urllib.parse import urlsplit
import streamlit.components.v1 as components
from pyvis.network import Network
from rdflib import RDF, RDFS
from knowledge import N, entity
from sources import source_link, report_destination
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
    svg=('<svg xmlns="http://www.w3.org/2000/svg" width="40" height="40" viewBox="0 0 40 40">'
         '<circle cx="20" cy="20" r="19" fill="#202831"/>'
         '<g fill="none" stroke="'+color+'" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round">'+shape+'</g></svg>')
    return 'data:image/svg+xml;base64,'+base64.b64encode(svg.encode()).decode()

def label(g,node):
    return str(g.value(node,RDFS.label) or node)

def draw(g,reports,case_id,filters,show_inferred):
    # The RDF graph is unchanged. The initial view intentionally hides redundant visual edges.
    net=Network(height='620px',width='100%',bgcolor='#111419',font_color='#d7dae0',directed=True,cdn_resources='in_line')
    case_node=entity('report',case_id)
    report_map={str(entity('report',r.id)):r for r in reports}
    source_map={str(entity('source',r.source)):r for r in reports if r.source}
    case=next((r for r in reports if r.id==case_id),None)
    blocked=set(case.domains if case else ())-{'discord.com','reddit.com','instagram.com','facebook.com','whatsapp.com','youtube.com','telegram.org','t.me','x.com'}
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
            contextual=typ=='Report' and (case_node,N.contextVerification,node) in g
            color='#ed7777' if focus else '#5cbfb1' if contextual else COLORS[typ]
            kind='Case' if focus else typ
            r=report_map.get(str(node)) or source_map.get(str(node))
            url=r.source if r and r.source.startswith('https://') else ''
            host=urlsplit(url).hostname or ''
            brand=txt if typ=='Platform' else source_brand(host) if typ in ('Report','Source') and not focus else ''
            fallback=icon(kind,color,txt if typ=='Platform' else '')
            image=brand_url(brand) or fallback
            # Use recognized public publisher favicons, never an arbitrary suspect domain.
            if not brand and url and source_link(url,blocked):
                publisher=next((d for d in PUBLISHERS if host==d or host.endswith('.'+d)),None)
                if publisher: image='https://www.google.com/s2/favicons?sz=64&domain='+publisher
            related=[]
            if r: related=[{'id':r.id,'title':r.title,'url':url,'host':host,'kind':r.source_kind,'date':r.published,'date_origin':r.date_origin,
                            'direct':bool(url and source_link(url,blocked)),
                            'openable':bool(url and report_destination(url,blocked)),
                            'excerpt':r.text[:1900]}]
            else:
                for q in reports:
                    if txt in q.platforms or txt in q.domains or txt in q.campaigns or any(txt==label(g,entity('tactic',t)) for t in q.tactics):
                        u=q.source if q.source.startswith('https://') else ''
                        if u: related.append({'id':q.id,'title':q.title,'url':u,'host':urlsplit(u).hostname or '',
                            'kind':q.source_kind,'date':q.published,'date_origin':q.date_origin,'direct':source_link(u,blocked),'openable':report_destination(u,blocked),'excerpt':q.text[:1900]})
            name='Your evidence' if focus else (r.title if typ=='Report' and r else txt.removeprefix('www.'))
            if len(name)>29: name=name[:26]+'…'
            meta[str(node)]={'title':r.title if r and not focus and typ=='Report' else txt,'type':'Submitted case' if focus else 'Topic verification · not a scam match' if contextual else typ,
                'description':('Contextual source only. Not included in scam-pattern reasoning.\n\n' if contextual else '')+r.text[:1900] if r else 'Related source evidence is listed below.',
                'source':host,'method':r.method if r else '', 'links':related,
                'facts':[label(g,o) for p in (N.usesTactic,N.mentionsPlatform,N.mentionsDomain,N.mentionsBrand) for o in g.objects(node,p)],
                'short':name,'image':image,'fallback':fallback,'color':color}
            x,y=positions.get(node,(0,0))
            net.add_node(str(node),label=name,shape='circularImage',image=image,brokenImage=fallback,
                         size=34 if focus else 24 if typ=='Report' else 20,borderWidth=2 if focus else 1,
                         color={'border':color,'background':'#1b222c','highlight':{'border':color,'background':'#263140'},
                                'hover':{'border':color,'background':'#263140'}},
                         title=html.escape(meta[str(node)]['title']),x=x,y=y,
                         fixed={'x':True,'y':True} if focus else False,physics=False,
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
                # Keep the original edges available, but hide non-case similarity links initially.
                secondary=(derived and not strong and (case_node not in (x,y) or p==N.similarPattern or (p==N.publicPatternMatch and (x,N.publicBrandPattern,y) in g))) or (not derived and not retrieval and case_node not in (x,y) and p not in (N.reportedBy,N.checkedDomain))
                net.add_edge(str(x),str(y),title=desc,dashes=[2,5] if retrieval else derived,
                    color={'color':'#ed7777' if strong else '#879bb5' if derived else '#5cbfb1' if context else '#343e4c' if retrieval else '#5a6878',
                           'highlight':'#e6b6b6','hover':'#c4cfdd','opacity':.88 if context else .78 if strong else .48},
                    width=2 if context else 2.2 if strong else 1.1,arrows={'to':{'enabled':False}},
                    hidden=secondary,secondary=secondary,derived=derived,
                    smooth={'enabled':False})
    net.set_options(json.dumps({'nodes':{'shapeProperties':{'useBorderWithImage':True}},
        'interaction':{'hover':True,'multiselect':True,'navigationButtons':False,'keyboard':{'enabled':True,'bindToWindow':False}},
        'physics':{'enabled':False},'edges':{'selectionWidth':1.5,'hoverWidth':1.5},
        'layout':{'improvedLayout':False}}))
    def script_json(obj):
        return json.dumps(obj,ensure_ascii=True).replace('<','\\u003c').replace('>','\\u003e').replace('&','\\u0026')
    template=(Path(__file__).parent/'graph_panel.html').read_text()
    panel=template.replace('__RT_CASE__',script_json(str(case_node))).replace('__RT_META__',script_json(meta))
    components.html(net.generate_html().replace('</body>',panel+'</body>'),height=760,scrolling=True)
