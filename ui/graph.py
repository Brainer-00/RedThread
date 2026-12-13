"""Interactive evidence graph. This module only renders knowledge, never infers it."""
import base64
import html
import json
from urllib.parse import urlsplit
import streamlit.components.v1 as components
from pyvis.network import Network
from rdflib import RDF, RDFS
from knowledge import N, entity

BRANDS={'Discord':('discord','5865F2'),'Reddit':('reddit','FF4500'),'WhatsApp':('whatsapp','25D366'),'Telegram':('telegram','26A5E4'),'Instagram':('instagram','E4405F'),'Facebook':('facebook','0866FF'),'VirusTotal':('virustotal','8A91F5'),'Trustpilot':('trustpilot','00B67A'),'YouTube':('youtube','FF3333')}
HOST_BRANDS={'discord.com':'Discord','reddit.com':'Reddit','whatsapp.com':'WhatsApp','telegram.org':'Telegram','t.me':'Telegram','instagram.com':'Instagram','facebook.com':'Facebook','virustotal.com':'VirusTotal','trustpilot.com':'Trustpilot','youtube.com':'YouTube'}

def source_brand(host):
    host=(host or '').lower()
    return next((brand for domain,brand in HOST_BRANDS.items() if host==domain or host.endswith('.'+domain)), '')

def brand_url(name):
    b=BRANDS.get(name)
    return 'https://cdn.simpleicons.org/'+b[0]+'/'+b[1] if b else None

COLORS={'Report':'#c5cbd4','Tactic':'#60c4a3','Domain':'#7aa8f0','Platform':'#e0b36a','Source':'#a6a3c9'}
SHAPES={
 'Report':'<rect x="10" y="7" width="20" height="26" rx="3"/><path d="M15 15h10M15 20h10M15 25h7"/>',
 'Tactic':'<path d="M20 7 33 31H7L20 7Z"/><path d="M20 15v7M20 26h.01"/>',
 'Domain':'<circle cx="20" cy="20" r="13"/><ellipse cx="20" cy="20" rx="6" ry="13"/><path d="M7 20h26"/>',
 'Platform':'<path d="M9 9h22v17H18l-9 6v-6H9z"/><path d="M15 16h10M15 20h7"/>',
 'Source':'<rect x="7" y="10" width="26" height="21" rx="3"/><path d="M12 15h16M12 20h6M21 20h7M12 25h16"/>',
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
         '<circle cx="20" cy="20" r="19" fill="#181d24" stroke="'+color+'" stroke-width="1.4"/>'
         '<g fill="none" stroke="'+color+'" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round">'+shape+'</g></svg>')
    return 'data:image/svg+xml;base64,'+base64.b64encode(svg.encode()).decode()

def label(g,node):
    return str(g.value(node,RDFS.label) or node)

def draw(g,reports,case_id,filters,show_inferred):
    net=Network(height='510px',width='100%',bgcolor='#111419',font_color='#d7dae0',directed=True,cdn_resources='in_line')
    meta={}; allowed=set(); case_node=entity('report',case_id) if case_id else None
    report_map={str(entity('report',r.id)):r for r in reports}
    source_map={str(entity('source',r.source)):r for r in reports if r.source}
    for typ in filters:
        for node in sorted(g.subjects(RDF.type,N[typ]),key=str):
            if node in allowed: continue
            allowed.add(node); txt=label(g,node); focus=node==case_node
            color='#f06a6a' if focus else COLORS[typ]
            kind='Case' if focus else typ
            r=report_map.get(str(node)) or source_map.get(str(node))
            host=urlsplit(r.source).hostname if r and r.source.startswith(('http://','https://')) else ''
            desc=r.text[:420] if r else 'Select a connected report to inspect the supporting excerpt.'
            brand=txt if typ=='Platform' else source_brand(host) if typ in ('Report','Source') and not focus else ''
            fallback=icon(kind,color,txt if typ=='Platform' else '')
            image=brand_url(brand) or fallback
            meta[str(node)]={'title':txt,'type': 'Submitted case' if focus else typ,'description':desc,
                             'source':host or ('Fictional source' if r and r.source.startswith('demo:') else ''),
                             'method':r.method if r else ''}
            node_label=('Your evidence' if focus else (r.id+' / '+r.title[:29] if typ=='Report' and r else txt[:35]))
            net.add_node(str(node),label=node_label,shape='circularImage',image=image,brokenImage=fallback,
                         size=30 if focus else 21,borderWidth=0,color=color,title=html.escape(txt),
                         font={'size':13,'color':'#d7dae0','face':'Arial'},mass=3 if focus else 1,
                         **({'x':0,'y':0} if focus else {}))
    edge_defs={N.usesTactic:'Tactic mentioned',N.mentionsDomain:'Domain mentioned',N.mentionsPlatform:'Platform mentioned',
               N.reportedBy:'Published by',N.checkedDomain:'Reputation lookup',N.independentOf:'Reviewed independence'}
    inferred={N.similarPattern:'Shared tactic',N.sharedIndicator:'Shared reviewed indicator',N.possibleAssociation:'Association lead',
              N.publicPatternMatch:'Public pattern match',N.publicDomainMatch:'Public domain mention'}
    for mapping,derived in [(edge_defs,False),(inferred,True)]:
        if derived and not show_inferred: continue
        for p,desc in mapping.items():
            for x,y in g.subject_objects(p):
                if x not in allowed or y not in allowed: continue
                strong=p==N.possibleAssociation
                net.add_edge(str(x),str(y),title=desc,dashes=derived,
                             color='#f06a6a' if strong else '#7e90a7' if derived else '#404854',
                             width=2.5 if strong else 1.2,arrows='to',
                             label='Association' if strong else '',font={'size':11,'color':'#f1a5a5','strokeWidth':0},
                             smooth={'enabled':True,'type':'curvedCW' if derived else 'continuous','roundness':.2})
    net.barnes_hut(gravity=-6800,central_gravity=.3,spring_length=135,spring_strength=.06,damping=.33,overlap=.6)
    net.set_options(json.dumps({'nodes':{'shapeProperties':{'useBorderWithImage':True}},'interaction':{'hover':True,'navigationButtons':False,'keyboard':{'enabled':True,'bindToWindow':False}},'physics':{'enabled':True,'barnesHut':{'gravitationalConstant':-6200,'centralGravity':.24,'springLength':145,'springConstant':.055,'damping':.35,'avoidOverlap':.7},'stabilization':{'enabled':True,'iterations':300,'fit':True}},'edges':{'selectionWidth':1.5,'hoverWidth':1.5}}))
    # JSON is escaped for the HTML script context; render external text with textContent only.
    data=json.dumps(meta,ensure_ascii=True).replace('<','\\u003c').replace('>','\\u003e').replace('&','\\u0026')
    panel="""<style>
    body{margin:0;background:#111419;color:#d7dae0;font:13px Arial,sans-serif}
    #mynetwork{border:0!important;box-sizing:border-box;background-image:radial-gradient(#323842 0.7px,transparent 0.7px);background-size:22px 22px}
    #rt-tools{display:flex;gap:6px;align-items:center;background:#191e25;border-bottom:1px solid #303743;padding:8px 12px;box-sizing:border-box}
    #rt-tools button{display:grid;place-items:center;min-width:34px;height:32px;border:1px solid #3b4350;border-radius:6px;background:#20262f;color:#e5e7eb;cursor:pointer;transition:background .16s,border-color .16s}
    #rt-tools button:hover,#rt-tools button:focus-visible{background:#303845;border-color:#ee7777;outline:none}
    #rt-tools input{flex:1;min-width:80px;max-width:260px;height:32px;background:#111419;color:#e5e7eb;border:1px solid #3b4350;border-radius:6px;padding:0 9px}
    #rt-tools input:focus-visible{outline:2px solid #ee7777} #rt-tools svg{width:16px;height:16px;stroke:currentColor;stroke-width:1.7;fill:none;stroke-linecap:round}
    #rt-inspector{box-sizing:border-box;padding:12px 16px;background:#191e25;border-top:1px solid #303743;min-height:88px;overflow-wrap:anywhere}
    #rt-inspector strong{font-size:14px;color:#f3f4f6} #rt-type{color:#a8b2c1;font-size:11px;margin-left:10px}
    #rt-desc{margin:6px 0;line-height:1.45;color:#c3c9d2} #rt-source{color:#98a4b5;font-size:11px}
    </style>
    <div id="rt-inspector"><strong id="rt-title">Evidence inspector</strong><span id="rt-type"></span><div id="rt-desc">Select a node to read its evidence and source.</div><div id="rt-source"></div></div>
    <script>const rtMeta=DATA;
    const toolbar=document.createElement('div'); toolbar.id='rt-tools';
    toolbar.innerHTML='<input id="rt-search" aria-label="Find a graph node" placeholder="Find a node"/><button id="rt-minus" aria-label="Zoom out" title="Zoom out"><svg viewBox="0 0 24 24"><path d="M5 12h14"/></svg></button><button id="rt-plus" aria-label="Zoom in" title="Zoom in"><svg viewBox="0 0 24 24"><path d="M5 12h14M12 5v14"/></svg></button><button id="rt-fit" aria-label="Fit graph" title="Fit graph"><svg viewBox="0 0 24 24"><path d="M8 4H4v4M16 4h4v4M4 16v4h4M20 16v4h-4"/></svg></button>';
    const canvas=document.getElementById('mynetwork'); canvas.parentNode.insertBefore(toolbar,canvas);
    const anim=window.matchMedia('(prefers-reduced-motion: reduce)').matches ? false : {duration:280,easingFunction:'easeInOutQuad'};
    const zoom=(factor)=>network.moveTo({scale:Math.min(3,Math.max(.15,network.getScale()*factor)),animation:anim});
    document.getElementById('rt-plus').onclick=()=>zoom(1.2); document.getElementById('rt-minus').onclick=()=>zoom(1/1.2);
    document.getElementById('rt-fit').onclick=()=>network.fit({animation:anim});
    document.getElementById('rt-search').addEventListener('keydown',e=>{if(e.key!=='Enter')return;const q=e.target.value.trim().toLowerCase(); if(!q)return;const hit=Object.keys(rtMeta).find(k=>rtMeta[k].title.toLowerCase().includes(q)); if(hit){network.selectNodes([hit]);network.focus(hit,{scale:1.1,animation:anim});inspect(hit);} });
    function inspect(id){const item=rtMeta[id];if(!item)return;document.getElementById('rt-title').textContent=item.title;document.getElementById('rt-type').textContent=item.type;document.getElementById('rt-desc').textContent=item.description;document.getElementById('rt-source').textContent=[item.source,item.method].filter(Boolean).join(' / ');}
    network.on('click', function(params){if(params.nodes.length)inspect(params.nodes[0]);});
    network.on('stabilizationIterationsDone',()=>network.fit({animation:anim}));
    /*
    network.on('click', function(params){
      if(!params.nodes.length) return;
      const item=rtMeta[params.nodes[0]]; if(!item)return;
      document.getElementById('rt-title').textContent=item.title;
      document.getElementById('rt-type').textContent=item.type;
      document.getElementById('rt-desc').textContent=item.description;
      document.getElementById('rt-source').textContent=[item.source,item.method].filter(Boolean).join(' / ');
    });
    */</script>""".replace('DATA',data,1)
    components.html(net.generate_html().replace('</body>',panel+'</body>'),height=725,scrolling=True)
