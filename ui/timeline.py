"""Activity analytics using retrieved report records only."""
from collections import Counter
from knowledge import is_generic_domain
from sources import publication_date
from urllib.parse import urlsplit
import altair as alt
import streamlit as st
from ui.evidence import show_source

def platform_name(url):
    host=(urlsplit(url).hostname or '').removeprefix('www.')
    names={'reddit.com':'Reddit','instagram.com':'Instagram','facebook.com':'Facebook','youtube.com':'YouTube','x.com':'X','twitter.com':'X','tiktok.com':'TikTok'}
    return next((v for k,v in names.items() if host==k or host.endswith('.'+k)),'Web publications')

def analytics_data(reports,case_id,selected):
    public=[r for r in reports if r.id!=case_id and r.source.startswith(('http://','https://'))]
    dated=sorted([r for r in public if publication_date(r.published)],key=lambda r:r.published,reverse=True)
    counts=Counter(r.published for r in dated)
    platforms=Counter(platform_name(r.source) for r in public)
    return public,dated,counts,platforms

def render_timeline(reports,case_id,selected,reputation=None,verification_ids=()):
    public,dated,counts,platforms=analytics_data(reports,case_id,selected)
    st.markdown('#### Reporting activity')
    st.caption('Publication dates are not confirmed incident dates. Counts describe this retrieved sample only.')
    a,b,c,d=st.columns(4)
    a.metric('Retrieved reports',len(public)); b.metric('Dated reports',len(dated))
    c.metric('Date coverage',f'{len(dated)/len(public):.0%}' if public else '—')
    d.metric('Source categories',len(platforms))
    if len(counts)>=2:
        relevant=Counter(r.published for r in dated if r.id in selected)
        context=Counter(r.published for r in dated if r.id in verification_ids and r.id not in selected)
        days=sorted(counts)
        data=[]
        running=matched=verified=0
        for day in days:
            running+=counts[day]; matched+=relevant[day]; verified+=context[day]
            data.extend([{'date':day,'reports':running,'on_date':counts[day],'series':'Retrieved'},
                         {'date':day,'reports':matched,'on_date':relevant[day],'series':'Included in reasoning'},
                         {'date':day,'reports':verified,'on_date':context[day],'series':'Topic verification'}])
        base=alt.Chart(alt.Data(values=data)).encode(
            x=alt.X('date:T',title=None,axis=alt.Axis(format='%b %Y',tickCount=5,labelOverlap='greedy',grid=False)),
            y=alt.Y('reports:Q',title='Cumulative dated reports',scale=alt.Scale(zero=True,domainMax=max(2,len(dated)+1)),axis=alt.Axis(tickMinStep=1,gridOpacity=.12)),
            color=alt.Color('series:N',title=None,scale=alt.Scale(domain=['Retrieved','Included in reasoning','Topic verification'],range=['#8ba1ba','#ef7979','#5cbfb1']),legend=alt.Legend(orient='top')),
            tooltip=[alt.Tooltip('date:T',title='Publication date',format='%B %d, %Y'),alt.Tooltip('series:N'),alt.Tooltip('reports:Q',title='Cumulative reports',format='d'),alt.Tooltip('on_date:Q',title='Reports on date',format='d')])
        chart=(base.mark_line(strokeWidth=2.5,interpolate='step-after')+base.mark_point(filled=True,size=80)).properties(height=265).interactive(bind_y=False).configure_view(stroke=None)
        st.altair_chart(chart,use_container_width=True)
        st.caption('Cumulative counts of dated reports in this search result only. The steps connect observed publication dates; they do not estimate unseen incidents.')
    else:
        st.info('A time trend needs at least two distinct publication dates. '+str(len(dated))+' dated report(s) recovered; no trend has been invented.')
    if platforms:
        st.markdown('#### Source distribution')
        data=[{'platform':p,'reports':n} for p,n in platforms.most_common()]
        palette=['#df7378','#89a9d0','#66b9a6','#d3b174','#a998d5','#a1abb8','#6d7b90']
        left,right=st.columns([1,1])
        with left:
            donut=alt.Chart(alt.Data(values=data)).mark_arc(innerRadius=64,outerRadius=110,stroke='#14171c',strokeWidth=2).encode(
                theta=alt.Theta('reports:Q'),color=alt.Color('platform:N',title=None,legend=alt.Legend(orient='bottom',columns=2),scale=alt.Scale(domain=[p for p,n in platforms.most_common()],range=palette)),
                tooltip=['platform:N','reports:Q']).properties(height=240).configure_view(stroke=None)
            st.altair_chart(donut,use_container_width=True)
        with right:
            st.dataframe([{'Platform / source':p,'Reports':n,'Share':f'{n/len(public):.0%}'} for p,n in platforms.most_common()],hide_index=True,use_container_width=True)
        st.caption('Distribution counts all retrieved reports, including undated sources; it does not count victims or unique incidents.')
    if dated:
        st.markdown('#### Dated reports')
        st.caption('Latest dated source: '+dated[0].published+(' (approximate)' if 'approximate' in dated[0].date_origin else ''))
        case=next(x for x in reports if x.id==case_id)
        blocked={d for d in case.domains if not is_generic_domain(d)}
        if reputation: blocked.add(reputation['domain'])
        for r in dated:
            with st.expander(r.published+(' (approx.)' if 'approximate' in r.date_origin else '')+' · '+r.title[:100]):
                st.caption('Included in reasoning' if r.id in selected else 'Topic verification' if r.id in verification_ids else 'Background or excluded')
                show_source(r,blocked,compact=True,context='timeline')
    unknown=len(public)-len(dated)
    if unknown:
        with st.expander(f'Undated reports ({unknown})'):
            for r in public:
                if not publication_date(r.published): st.text(r.id+' · '+r.title)
