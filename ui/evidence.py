"""Safe source presentation. Never make suspected domains directly clickable."""
from urllib.parse import urlsplit
import streamlit as st

from sources import source_link, report_destination

def show_source(r,blocked=(),compact=False,context='sources'):
    host=urlsplit(r.source).hostname or 'Source'
    st.caption(host+' · '+r.source_kind+(' · '+r.published+' ('+r.date_origin+')' if r.published else ' · Date unavailable'))
    if not compact: st.text(r.text)
    if source_link(r.source,blocked):
        st.link_button('Read original source',r.source,use_container_width=False)
    elif report_destination(r.source,blocked):
        st.caption('Unverified public source. Do not enter credentials or download anything.')
        if st.checkbox('I understand — allow this source to open',key='open_source_'+context+'_'+r.id):
            st.link_button('Open unverified source',r.source)
        st.code(r.source,language=None)
    else:
        st.code(r.source,language=None)
        st.caption('Suspected or unsupported destination; direct opening disabled.')
