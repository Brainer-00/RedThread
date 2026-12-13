"""Publication timeline; no fabricated dates or estimated incident counts."""
from collections import Counter
from urllib.parse import urlsplit
import streamlit as st
from ui.evidence import show_source

def render_timeline(reports,case_id,selected,reputation=None):
    public=[r for r in reports if r.id!=case_id and r.source.startswith(('http://','https://'))]
    dated=sorted([r for r in public if r.published],key=lambda r:r.published,reverse=True)
    st.markdown('#### Publication activity')
    st.caption('Dates are source publication dates, not confirmed dates of fraud. Relative provider dates are marked approximate. This is the retrieved sample, not the total number of incidents.')
    if dated:
        counts=Counter(r.published[:7] for r in dated)
        st.bar_chart({'Month':sorted(counts),'Published reports':[counts[m] for m in sorted(counts)]},x='Month',y='Published reports',color='#d66b70')
        st.caption('Latest dated report: '+dated[0].published+(' (approximate)' if 'approximate' in dated[0].date_origin else ''))
        for r in dated:
            host=urlsplit(r.source).hostname or ''
            with st.expander(r.published+(' (approx.)' if 'approximate' in r.date_origin else '')+' · '+r.title[:110]):
                st.caption(host+' · '+('Included in reasoning' if r.id in selected else 'Background or excluded'))
                case=next(x for x in reports if x.id==case_id)
                blocked=set(case.domains)-{'reddit.com','facebook.com','instagram.com','youtube.com','discord.com','x.com'}
                if reputation: blocked.add(reputation['domain'])
                show_source(r,blocked,compact=True,context='timeline')
    else: st.info('No reliable publication dates were returned. The timeline is empty rather than estimated.')
    unknown=len(public)-len(dated)
    if unknown: st.caption(str(unknown)+' retrieved report(s) have no reliable publication date; see Sources.')
