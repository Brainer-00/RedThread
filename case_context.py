"""Public topic context, separate from scam tactics and fraud conclusions.

Only predefined public topics and locations leave the app as search terms.
A fine, payment notice, or delivery mention is not itself evidence of fraud.
"""
import re
from urllib.parse import urlsplit

TOPIC_PATTERNS={
    'traffic_fine':r'\be[\s-]*chall[ae]n\w*\b|\btraffic\s+(?:e[\s-]*)?(?:chall[ae]n\w*|fine\w*|ticket\w*|penalt\w*|violation\w*)\b|\b(?:parking|speeding|road)\s+(?:fine\w*|ticket\w*|penalt\w*)\b|\bfaceless\s+e[\s-]*ticketing\b',
    'parcel_delivery':r'\b(?:parcel|package|courier|shipment|postal|delivery|tracking number)\b',
    'recruitment':r'\b(?:jobs?|recruit\w*|employment|hiring|vacanc\w*|work offer|task deposit)\b',
    'giveaway':r'\b(?:giveaways?|casino|lottery|prize|promotional code|promo code|free bonus)\b',
    'investment':r'\b(?:investment\w*|trading platform|guaranteed returns?|guaranteed profit)\b',
    'banking':r'\b(?:bank(?:ing)?|credit card|debit card|account verification|easypaisa|jazzcash|paypal)\b',
    'utility_bill':r'\b(?:electricity|gas|water|utility|internet)\s+(?:bills?|payments?|disconnection)\b',
    'tax_notice':r'\b(?:tax(?:es)?\s+(?:notice|refund|payment|bill|fine)|tax authority|tax department)\b',
    'marketplace':r'\b(?:marketplace|online shopping|online seller|classifieds|olx)\b',
    'account_security':r'\b(?:account (?:hacked|compromised|recovery|suspended|locked)|password reset|security alert|compromised account)\b',
}
TOPIC_TERMS={
    'traffic_fine':'traffic e-challan fine payment SMS',
    'parcel_delivery':'parcel delivery tracking payment SMS',
    'recruitment':'job recruitment offer',
    'giveaway':'online giveaway prize promotion',
    'investment':'investment trading offer',
    'banking':'bank account payment verification',
    'utility_bill':'utility bill payment notice',
    'tax_notice':'tax notice payment refund',
    'marketplace':'online marketplace buyer seller payment',
    'account_security':'account security notification',
}
# Explicit public place names only; never send an arbitrary address or location fragment.
PLACES=('Karachi','Sindh','Lahore','Punjab','Islamabad','Rawalpindi','Peshawar','Quetta','Pakistan','London','United Kingdom','United States','India','Dubai','United Arab Emirates')
# Recognized government hosts, not a whitelist of all safe websites.
OFFICIAL_TRAFFIC={'karachipolice.gov.pk','sindhpolice.gov.pk','psca.gop.pk','islamabadpolice.gov.pk'}
def topics(text):
    found=[name for name,pattern in TOPIC_PATTERNS.items() if re.search(pattern,text,re.I)]
    # Payment providers mentioned in a traffic/utility/tax notice do not change the subject.
    if any(name in found for name in ('traffic_fine','utility_bill','tax_notice')):
        found=[name for name in found if name not in ('banking',)]
    return found

def places(text):
    return [name for name in PLACES if re.search(r'\b'+re.escape(name)+r'\b',text,re.I)]

def official_traffic(url):
    host=(urlsplit(url).hostname or '').lower()
    return any(host==d or host.endswith('.'+d) for d in OFFICIAL_TRAFFIC)

def report_context(case,report):
    """Case topic/jurisdiction match; title can support retrieval context, not RDF tactics."""
    expected=set(topics(case.text))
    observed=set(topics(report.title+' '+report.text))
    if not expected or not (expected&observed): return False
    if 'traffic_fine' in expected:
        if 'traffic_fine' not in observed: return False
        wanted=set(places(case.text))
        actual=set(places(report.title+' '+report.text))
        # Local procedures must not be inferred from other jurisdictions.
        if wanted&{'Karachi','Sindh'}:
            host=(urlsplit(report.source).hostname or '').lower()
            local_host=any(host==d or host.endswith('.'+d) for d in ('karachipolice.gov.pk','sindhpolice.gov.pk'))
            return bool(actual&{'Karachi','Sindh'} or local_host)
        cities=wanted&{'Lahore','Punjab','Islamabad','Rawalpindi','Peshawar','Quetta','London','Dubai'}
        if cities and not cities&actual: return False
    return True
