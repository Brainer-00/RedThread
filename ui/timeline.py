"""Publication timeline; no fabricated dates or estimated incident counts."""
from collections import Counter
import altair as alt
from urllib.parse import urlsplit
import streamlit as st
from ui.evidence import show_source

def render_timeline(reports,case_id,selected,reputation=None):
    public=[r for r in reports if r.id!=case_id and r.source.startswith(('http://','https://'))]
    dated=sorted([r for r in public if r.published],key=lambda r:r.published,reverse=True)
    st.markdown('#### Report activity')
    st.caption('Dates are source publication dates, not confirmed dates of fraud. Relative provider dates are marked approximate. This is the retrieved sample, not the total number of incidents.')
    if dated:
        counts=Counter(r.published for r in dated)
        relevant=Counter(r.published for r in dated if r.id in selected)
        days=sorted(counts)
        data=[{'date':d,'reports':counts[d],'series':'All dated reports'} for d in days]
        data += [{'date':d,'reports':relevant[d],'series':'Included in reasoning'} for d in days]
        # Native temporal axis preserves real spacing and avoids implying a continuous daily incident count.
        base=alt.Chart(alt.Data(values=data)).encode(
            x=alt.X('date:T',title=None,axis=alt.Axis(format='%b %d, %Y',labelOverlap=True,grid=False)),
            y=alt.Y('reports:Q',title='Published reports',scale=alt.Scale(zero=True),axis=alt.Axis(tickMinStep=1,gridOpacity=.12)),
            color=alt.Color('series:N',title=None,scale=alt.Scale(domain=['All dated reports','Included in reasoning'],range=['#849bb9','#ef7979']),legend=alt.Legend(orient='top',symbolType='stroke')),
            tooltip=[alt.Tooltip('date:T',title='Publication date',format='%B %d, %Y'),alt.Tooltip('series:N',title='Series'),alt.Tooltip('reports:Q',title='Reports',format='d')])
        lines=base.mark_line(strokeWidth=2.5,interpolate='linear')
        dots=base.mark_point(filled=True,size=64,opacity=1)
        chart=(lines+dots).properties(height=300).interactive(bind_y=False).configure_view(stroke=None)
        st.altair_chart(chart,use_container_width=True)
        st.caption('Each point counts retrieved reports published on that date. Connecting lines guide the eye; days without dated results are not estimated.')
        a,b,c=st.columns(3)
        a.metric('Dated reports',len(dated)); b.metric('Included in reasoning',sum(relevant.values())); c.metric('Undated reports',len(public)-len(dated))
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
