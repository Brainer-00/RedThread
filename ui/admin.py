"""Server-side administrator session and service credentials.

The password and provider keys live only in Streamlit secrets / environment.
Public sessions never receive provider credentials or make provider requests.
"""
import hashlib
import hmac
import os
import time
from collections import deque
from threading import Lock
import streamlit as st
from ai_client import DEFAULT_MODEL, SECOND_MODEL

SESSION_TTL = 3600
FAILURE_WINDOW = 120
MAX_FAILURES = 8

def secret(name, default=''):
    # Streamlit secrets are normally top-level; also accept common TOML sections.
    try:
        value=st.secrets.get(name)
        if value is None:
            for section in ('secrets','admin','api'):
                group=st.secrets.get(section, {})
                if hasattr(group,'get'):
                    value=group.get(name)
                    if value is not None: break
        if value is not None:
            return value if isinstance(value,str) else ''
    except Exception:
        pass
    return os.environ.get(name, default)

def password():
    value=secret('ADMIN_PASSWORD')
    return value if len(value)>=16 and value.strip() else ''

def configuration_message():
    value=secret('ADMIN_PASSWORD')
    if not value:
        return 'ADMIN_PASSWORD was not found as a nonempty text secret. Add it at the top level in Streamlit app settings > Secrets, then save and reboot.'
    if not password():
        return 'ADMIN_PASSWORD was found, but must contain at least 16 characters and cannot be blank. Update it in Streamlit Secrets, then save and reboot.'
    return 'Administrator sign-in is ready.'

def authorized():
    expected=password()
    proof=st.session_state.get('_admin_proof','')
    expires=st.session_state.get('_admin_expiry',0)
    return bool(expected and proof and time.monotonic()<expires and
                hmac.compare_digest(proof,hashlib.sha256(expected.encode()).hexdigest()))

@st.cache_resource(show_spinner=False)
def attempts():
    return Lock(), deque()

def login():
    entered=st.session_state.pop('_admin_input','')
    expected=password()
    lock,failed=attempts()
    now=time.monotonic()
    with lock:
        while failed and now-failed[0]>=FAILURE_WINDOW:
            failed.popleft()
        if len(failed)>=MAX_FAILURES:
            st.session_state['_admin_error']='Too many attempts. Try again in two minutes.'
            return
        if not expected or not hmac.compare_digest(entered.encode(),expected.encode()):
            failed.append(now)
            st.session_state['_admin_error']='Incorrect password or admin access not configured.'
            return
    st.session_state['_admin_proof']=hashlib.sha256(expected.encode()).hexdigest()
    st.session_state['_admin_expiry']=now+SESSION_TTL
    st.session_state.pop('_admin_error',None)

def logout():
    # Clear private evidence and results in addition to the session credential.
    for key in list(st.session_state.keys()):
        del st.session_state[key]

def credentials():
    """Fail closed on each render. Never expose raw secrets in widgets."""
    if not authorized():
        return '', '', DEFAULT_MODEL, '', '', SECOND_MODEL
    return (secret('FIRECRAWL_API_KEY'),secret('APINEX_API_KEY'),
            secret('APINEX_MODEL',DEFAULT_MODEL),secret('VIRUSTOTAL_API_KEY'),
            secret('APINEX_API_KEY_2'),secret('APINEX_MODEL_2',SECOND_MODEL))

def render():
    with st.sidebar:
        with st.expander('Administrator',expanded=not authorized()):
            if authorized():
                st.caption('Administrator session · 60-minute lifetime')
                st.button('Sign out',on_click=logout,use_container_width=True)
            elif not password():
                st.warning(configuration_message())
                st.caption('API access remains locked. No secret values are displayed.')
            else:
                if '_admin_proof' in st.session_state:
                    st.session_state.pop('_admin_proof',None)
                    st.session_state.pop('_admin_expiry',None)
                    st.session_state.pop('result',None)
                    st.session_state.pop('ai_notes',None)
                with st.form('admin_login',clear_on_submit=True):
                    st.text_input('Admin password',type='password',key='_admin_input',placeholder='Enter your administrator password')
                    st.form_submit_button('Sign in',on_click=login,use_container_width=True)
                if st.session_state.get('_admin_error'):
                    st.error(st.session_state['_admin_error'])
    return credentials()
