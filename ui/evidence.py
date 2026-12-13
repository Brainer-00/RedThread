"""Safe source presentation. Never make suspected domains directly clickable."""
from urllib.parse import urlsplit
import streamlit as st

PUBLIC_HOSTS={'reddit.com','bitdefender.com','cyberdaily.au','propakistani.pk','kaspersky.com','f-secure.com','ftc.gov','consumer.ftc.gov','discord.com','support.discord.com','bbb.org','trustpilot.com','getsafeonline.dsa.ee.cy','ladbible.com','scamwatch.gov.au','microsoft.com','google.com','norton.com','malwarebytes.com','bleepingcomputer.com','thehackernews.com','allaboutcookies.org','gridinsoft.com','scam-detector.com'}

def source_link(url, blocked=()):
    try:
        u=urlsplit(url); host=(u.hostname or '').lower().rstrip('.')
        if u.scheme!='https' or u.username or u.password or u.port not in (None,443): return False
        if any(host==x or host.endswith('.'+x) for x in blocked): return False
        if not any(host==x or host.endswith('.'+x) for x in PUBLIC_HOSTS): return False
        if host=='reddit.com' or host.endswith('.reddit.com'):
            return '/comments/' in u.path
        if host.endswith('discord.com'): return host=='support.discord.com' or u.path.startswith('/safety')
        return bool(u.path and u.path!='/')
    except ValueError: return False

def show_source(r,blocked=(),compact=False):
    host=urlsplit(r.source).hostname or 'Source'
    st.caption(r.id+' · '+host)
    if not compact: st.text(r.text)
    if source_link(r.source,blocked):
        st.link_button('Read original source',r.source,use_container_width=False)
    else:
        st.text(r.source)
        st.caption('Unreviewed destination · verify independently before visiting.')
