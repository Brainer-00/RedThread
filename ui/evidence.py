"""Safe source presentation. Never make suspected domains directly clickable."""
from urllib.parse import urlsplit
import streamlit as st

from sources import source_link

def show_source(r,blocked=(),compact=False):
    host=urlsplit(r.source).hostname or 'Source'
    st.caption(r.id+' · '+host+' · '+r.source_kind)
    if not compact: st.text(r.text)
    if source_link(r.source,blocked):
        st.link_button('Read original source',r.source,use_container_width=False)
    else:
        st.text(r.source)
        st.caption('Unreviewed destination · verify independently before visiting.')
