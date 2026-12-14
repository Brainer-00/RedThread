"""Live investigation activity, rendered from real backend events only."""
from html import escape
from urllib.parse import urlsplit
import streamlit as st
from concurrent.futures import ThreadPoolExecutor
from queue import Queue, Empty

STAGES = (
    ('evidence','Analyze submitted evidence'),
    ('search','Search public reports'),
    ('articles','Read relevant articles'),
    ('analysis','Compare evidence across sources'),
    ('reputation','Check domain reputation'),
    ('graph','Construct knowledge graph'),
    ('summary','Prepare the answer'),
)
# Fixed, recognized public publishers only. No requests to arbitrary indicator domains.
PUBLISHERS = {
    'bitdefender.com':'Bitdefender', 'propakistani.pk':'ProPakistani',
    'reddit.com':'Reddit', 'cyberdaily.au':'Cyber Daily', 'discord.com':'Discord',
    'kaspersky.com':'Kaspersky', 'ftc.gov':'FTC', 'trustpilot.com':'Trustpilot',
    'bleepingcomputer.com':'BleepingComputer', 'thehackernews.com':'The Hacker News',
    'facebook.com':'Facebook','instagram.com':'Instagram','youtube.com':'YouTube','x.com':'X','tiktok.com':'TikTok','fbi.gov':'FBI','consumerfinance.gov':'CFPB','occ.gov':'OCC','ic3.gov':'IC3','ladbible.com':'LADbible', 'malwarebytes.com':'Malwarebytes',
    'microsoft.com':'Microsoft', 'scamwatch.gov.au':'Scamwatch',
    'bisp.gov.pk':'BISP','nadra.gov.pk':'NADRA','pta.gov.pk':'PTA','sbp.org.pk':'State Bank of Pakistan',
    'karachipolice.gov.pk':'Karachi Police','sindhpolice.gov.pk':'Sindh Police','uspis.gov':'US Postal Inspection Service','mcafee.com':'McAfee',
}
CHECK='<svg viewBox="0 0 20 20" fill="none" aria-hidden="true"><circle cx="10" cy="10" r="7.4"/><path d="m6.5 10 2.3 2.3 4.7-5"/></svg>'
PENDING='<svg viewBox="0 0 20 20" fill="none" aria-hidden="true"><circle cx="10" cy="10" r="6.6"/></svg>'
SKIPPED='<svg viewBox="0 0 20 20" fill="none" aria-hidden="true"><circle cx="10" cy="10" r="7.4"/><path d="M6.5 10h7"/></svg>'
ERROR='<svg viewBox="0 0 20 20" fill="none" aria-hidden="true"><circle cx="10" cy="10" r="7.4"/><path d="M10 6v5m0 3h.01"/></svg>'
SPINNER='<svg viewBox="0 0 24 24" class="rt-think" fill="none" aria-hidden="true">'+''.join('<path d="M12 3v5" transform="rotate('+str(i*30)+' 12 12)" style="--i:'+str(i)+'"/>' for i in range(12))+'</svg>'

def source_tile(report):
    host=(urlsplit(report.source).hostname or 'Public source').lower()
    known=next((d for d in PUBLISHERS if host==d or host.endswith('.'+d)),None)
    label=PUBLISHERS.get(known,host)
    # Only the fixed publisher identifier is used in a favicon request.
    if known:
        icon='<img src="https://www.google.com/s2/favicons?sz=32&amp;domain='+escape(known,quote=True)+'" alt="" width="16" height="16" loading="lazy" referrerpolicy="no-referrer">'
    else:
        icon='<svg viewBox="0 0 20 20" fill="none" aria-hidden="true"><rect x="5" y="3" width="10" height="14" rx="2"/><path d="M8 7h4M8 10h4M8 13h3"/></svg>'
    return ('<div class="rt-source-tile">'+icon+'<div><strong>'+escape(label)+'</strong>'
            '<small>'+escape(report.title[:125])+'</small></div></div>')

class InvestigationActivity:
    def __init__(self):
        self.status=st.status('Investigating evidence',expanded=True,state='running')
        with self.status:
            self.slot=st.empty()
        self.active=None
        self.visited=set()
        self.details={}
        self.sources={}
        self.finished=False
        self.failed=False
        self.message='Starting investigation'
        self.paint()

    def update(self,message,source=None,stage=None):
        self.message=message
        if stage:
            self.active=stage
            self.visited.add(stage)
        if self.active:
            self.details[self.active]=message
        if message=='No usable search clues': self.visited.discard('search')
        if source:
            self.sources[source.source]=source
        self.paint()
        self.status.update(label=message, state='running', expanded=True)

    def finish(self):
        self.finished=True
        self.message='Investigation complete'
        self.details['graph']='Formal inference complete'
        if 'summary' in self.visited: self.details['summary']='Answer stage finished'
        self.paint()
        self.status.update(label='Investigation complete',state='complete',expanded=False)

    def fail(self):
        self.failed=True
        self.message='Investigation interrupted'
        self.paint()
        self.status.update(label='Investigation interrupted',state='error',expanded=True)

    def paint(self):
        active_index=next((i for i,(key,_) in enumerate(STAGES) if key==self.active),-1)
        rows=[]
        for i,(key,label) in enumerate(STAGES):
            if key==self.active and self.failed: state,icon='failed',ERROR
            elif key in self.visited and (key!=self.active or self.finished): state,icon='done',CHECK
            elif key==self.active and not self.finished: state,icon='active',SPINNER
            elif i<active_index or self.finished: state,icon='skipped',SKIPPED
            else: state,icon='pending',PENDING
            detail=self.details.get(key,'Not requested or available' if state=='skipped' else '')
            sources=''
            if key=='search' and self.sources:
                source_rows=''.join(source_tile(r) for r in list(self.sources.values())[-8:])
                sources=('<div class="rt-source-list"><div class="rt-source-count">'+str(len(self.sources))+
                         ' public sources discovered</div>'+source_rows+'</div>')
            rows.append('<div class="rt-activity-row '+state+'"><div class="rt-stage-icon">'+icon+
                        '</div><div class="rt-stage-body"><strong>'+escape(label)+'</strong>'+
                        ('<div class="rt-stage-detail">'+escape(detail)+'</div>' if detail else '')+sources+'</div></div>')
        head_icon=ERROR if self.failed else CHECK if self.finished else SPINNER
        self.slot.markdown('<section class="rt-activity" role="status" aria-live="polite"><div class="rt-activity-head">'+head_icon+
                           '<div><strong>'+escape(self.message)+'</strong><small>'+
                           ('Review the results below.' if self.finished else 'Preserving collected evidence if a service is unavailable.')+
                           '</small></div></div><div class="rt-activity-list">'+''.join(rows)+'</div></section>',
                           unsafe_allow_html=True)


def run_investigation(fn, args, activity):
    """Worker owns HTTP requests; Streamlit's script thread owns UI and session state."""
    events=Queue()
    def notify(message,source=None,stage=None):
        events.put((message,source,stage))
    # The worker is joined before returning: no orphaned requests or Streamlit calls off-thread.
    with ThreadPoolExecutor(max_workers=1) as pool:
        future=pool.submit(fn,*args,notify)
        while not future.done() or not events.empty():
            try:
                activity.update(*events.get(timeout=.2))
            except Empty:
                continue
        return future.result()
