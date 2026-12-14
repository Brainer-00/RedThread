"""Public topic context, separate from scam tactics and fraud conclusions.

Only predefined public topics and locations leave the app as search terms.
A fine, payment notice, or delivery mention is not itself evidence of fraud.
"""
import re
from urllib.parse import urlsplit

TOPIC_PATTERNS={
    'benefit_notice':r'\b(?:BISP|Benazir Income Support(?: Programme| Program)?|Benazir Kafalat|Ehsaas (?:program|programme|payment)|8171)\b',
    'government_benefit':r'\b(?:government (?:benefits?|grants?|cash assistance)|benefit payment|social security benefit)\b',
    'identity_document':r'\b(?:identity card renewal|identity document verification|passport renewal)\b',
    'task_work':r'\b(?:product boosting|app optimization|optimization tasks?|rating (?:restaurants?|products?)|rate (?:restaurants?|products?)|paid (?:ratings?|reviews?|tasks?)|(?:top up|recharge|deposit).{0,65}(?:withdraw|unlock).{0,25}(?:earnings|tasks?|balance|money)?|negative (?:task |account )?balance)\b',
    'unordered_package':r'\b(?:brushing scam|unordered (?:package|parcel)|unexpected (?:package|parcel)|(?:package|parcel|item).{0,45}(?:never ordered|did not order|didn.t order)|(?:never ordered|did not order|didn.t order).{0,45}(?:package|parcel|item))\b',
    'qr_payment':r'\b(?:QR[\s-]*code|quishing)\b',
    'tech_support':r'\b(?:tech(?:nical)? support|remote access|computer virus warning|screen sharing|AnyDesk|TeamViewer)\b',
    'rental':r'\b(?:rental (?:listing|deposit|property|scam)|apartment (?:viewing|deposit|rental)|landlord|house viewing)\b',
    'romance':r'\b(?:romance scam|online dating|dating app|long.distance relationship|online boyfriend|online girlfriend)\b',
    'invoice':r'\b(?:invoice|business email compromise|vendor bank details|supplier bank details)\b',
    'sim_security':r'\b(?:SIM swap|SIM replacement|SIM registration|SIM blocked|PTA SIM|SIM verification)\b',
    'ticket_resale':r'\b(?:concert tickets?|event tickets?|ticket resale|match tickets?)\b',
    'identity_notice':r'\b(?:NADRA|CNIC (?:renewal|verification|blocked))\b',
    'account_recovery':r'\b(?:recovery scam|recover (?:my |your )?(?:lost |stolen )?(?:funds|crypto|money)|fund recovery|chargeback service)\b',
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
    'benefit_notice':'Pakistan BISP 8171 benefit payment verification',
    'government_benefit':'government benefit payment verification fraud advisory',
    'identity_document':'identity document renewal verification fraud advisory',
    'task_work':'online paid rating tasks top up withdraw earnings',
    'unordered_package':'unexpected unordered package brushing scam',
    'qr_payment':'QR code phishing safety',
    'tech_support':'technical support remote access scam',
    'rental':'rental listing deposit verification',
    'romance':'online dating romance scam',
    'invoice':'invoice payment bank details change verification',
    'sim_security':'SIM replacement verification SIM swap',
    'ticket_resale':'event ticket resale fraud',
    'identity_notice':'NADRA identity verification CNIC notice',
    'account_recovery':'lost funds recovery service scam',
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
FINANCIAL_PROVIDERS={'JazzCash':(r'\bjazz\s*cash\b','jazzcash.com.pk'),
                     'Easypaisa':(r'\beasy\s*paisa\b','easypaisa.com.pk'),
                     'PayPal':(r'\bpaypal\b','paypal.com')}

def financial_providers(text):
    return [name for name,(pattern,_) in FINANCIAL_PROVIDERS.items() if re.search(pattern,text,re.I)]

def topics(text):
    found=[name for name,pattern in TOPIC_PATTERNS.items() if re.search(pattern,text,re.I)]
    if financial_providers(text) and 'banking' not in found: found.append('banking')
    if 'traffic_fine' not in found and not re.search(r'\b(?:university|college|tuition|admission|school|exam)\b',text,re.I) and re.search(r'\bchal{1,2}[ae]n(?:s)?\b',text,re.I):
        if not set(found)&{'tax_notice','utility_bill'} and (
            re.search(r'\b(?:traffic|vehicle|car|bike|driv\w*|fine|violation|police|sms|ticket|payment|pay|alert|received|register\w*)\b',text,re.I)
            or set(places(text))&{'Karachi','Sindh','Lahore','Punjab','Islamabad','Rawalpindi','Peshawar','Quetta','Pakistan'}):
            found.insert(0,'traffic_fine')
    if any(name in found for name in ('traffic_fine','utility_bill','tax_notice')):
        found=[name for name in found if name not in ('banking',)]
    for primary, secondary in (
        ('benefit_notice',('banking','government_benefit')), ('task_work',('recruitment','banking','investment')),
        ('unordered_package',('parcel_delivery','qr_payment')), ('identity_notice',('banking','identity_document')),
        ('sim_security',('account_security',)), ('account_recovery',('investment',)),
        ('invoice',('banking',)), ('ticket_resale',('marketplace',)),
    ):
        if primary in found:
            found=[x for x in found if x not in secondary]
    return found

def places(text):
    return [name for name in PLACES if re.search(r'\b'+re.escape(name)+r'\b',text,re.I)]

def official_traffic(url):
    try: host=(urlsplit(url).hostname or '').lower()
    except (ValueError,TypeError): return False
    return any(host==d or host.endswith('.'+d) for d in OFFICIAL_TRAFFIC)

def report_context(case,report):
    """Case topic/jurisdiction match; title can support retrieval context, not RDF tactics."""
    expected=set(topics(case.text))
    observed=set(topics(report.title+' '+report.text))
    if not expected: return anchor_match(case,report)
    if not (expected&observed): return False
    if expected&SPECIFIC_CONTEXT and not (expected&observed&SPECIFIC_CONTEXT): return False
    if 'banking' in expected:
        named=financial_providers(case.text)
        if named and not set(named)&set(financial_providers(report.title+' '+report.text)):
            host=(urlsplit(report.source).hostname or '').lower()
            if not any(host==FINANCIAL_PROVIDERS[n][1] or host.endswith('.'+FINANCIAL_PROVIDERS[n][1]) for n in named):
                return False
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


# Fallback fetch targets, not stored evidence.
KARACHI_TRAFFIC_REFERENCES=(
    ('Karachi Police e-challan fraud advisory','https://karachipolice.gov.pk/public-announcement/beware-of-fraud-e-challan-messages/'),
    ('Geo News — Karachi traffic police warning','https://www.geo.tv/latest/626089-karachi-traffic-police-warn-citizens-of-fake-e-challan-sms-scam'),
    ('ProPakistani — Karachi traffic police warning','https://propakistani.pk/2025/10/30/karachi-traffic-police-warns-citizens-about-fake-e-challan-sms/'),
)

def verification_targets(case):
    if 'traffic_fine' in topics(case.text) and set(places(case.text))&{'Karachi','Sindh'}:
        return KARACHI_TRAFFIC_REFERENCES
    if 'banking' in topics(case.text) and 'JazzCash' in financial_providers(case.text):
        return (('JazzCash customer support and security guidance','https://www.jazzcash.com.pk/contact-us/'),)
    if 'giveaway' in topics(case.text) and re.search(r'\bmr\.?\s*beast\b',case.text,re.I):
        return (('Bitdefender report on compromised Discord accounts and fake giveaways','https://www.bitdefender.com/en-us/blog/hotforsecurity/hackers-are-using-stolen-discord-accounts-to-spread-fake-mrbeast-giveaways'),)
    return ()

def retry_queries(case):
    """Simpler searches if a topic-aware first pass produced no contextual hit."""
    known=topics(case.text)
    if not known:
        clues=public_anchors(case.text)
        return [(' '.join(clues[:4])+' fraud warning',False)] if len(clues)>=2 else []
    location=' '.join(places(case.text)[:2]+financial_providers(case.text)[:2])
    if known[0]=='traffic_fine':
        return [(' '.join(x for x in (location,'challan SMS fake police') if x),False),
                (' '.join(x for x in (location,'e-challan official verification') if x),False)]
    return [(' '.join(x for x in (location,TOPIC_TERMS[known[0]],'official advisory') if x),False)]


# Non-identifying concepts for unfamiliar inputs.
SPECIFIC_CONTEXT={'government_benefit','identity_document','benefit_notice','task_work','unordered_package','tech_support','rental','romance','invoice','sim_security','ticket_resale','identity_notice','account_recovery'}
ANCHORS={
    'escrow':r'\bescrow\b','overpayment':r'\boverpay(?:ment|s|ing)?\b',
    'refund':r'\brefund(?:s|ed)?\b','cheque':r'\b(?:cheque|check) (?:payment|deposit|clearance|cleared)\b',
    'gift card':r'\bgift cards?\b','reshipping':r'\b(?:reshipping|reship|forward packages)\b',
    'shipping insurance':r'\bshipping insurance\b','customs fee':r'\bcustoms (?:fee|charge|duty)\b',
    'copyright notice':r'\bcopyright (?:notice|claim|violation|infringement)\b',
    'verification badge':r'\b(?:verification badge|blue tick|verified badge)\b',
    'digital wallet':r'\b(?:digital wallet|mobile wallet|crypto wallet)\b',
    'seed phrase':r'\b(?:seed phrase|recovery phrase|wallet phrase)\b',
    'screen sharing':r'\bscreen shar(?:e|ing)\b','remote access':r'\bremote access\b',
    'advance deposit':r'\b(?:advance deposit|security deposit|upfront deposit)\b',
    'activation fee':r'\bactivation fee\b','processing fee':r'\bprocessing fee\b',
    'insurance claim':r'\binsurance claim\b','identity verification':r'\bidentity verification\b',
    'fake review':r'\bfake reviews?\b','merchant dispute':r'\bmerchant dispute\b',
    'account takeover':r'\baccount takeover\b','payment reversal':r'\bpayment reversal\b',
    'voice cloning':r'\b(?:voice clon(?:e|ing)|cloned voice)\b','deepfake':r'\bdeepfakes?\b',
    'impersonation':r'\bimpersonat\w*\b','gift voucher':r'\bgift vouchers?\b',
    'loan approval':r'\bloan (?:approval|approved|offer)\b','loan fee':r'\bloan (?:fee|processing charge)\b',
    'subscription renewal':r'\bsubscription renewal\b','cancellation fee':r'\bcancellation fee\b',
    'charity donation':r'\b(?:charity donation|fundraiser|fundraising)\b',
    'account suspension':r'\baccount (?:suspension|suspended)\b',
    'marketplace payment':r'\bmarketplace payment\b','cash on delivery':r'\bcash on delivery\b',
}
def public_anchors(text):
    return [k for k,p in ANCHORS.items() if re.search(p,text,re.I)]

def anchor_match(case,report):
    common=set(public_anchors(case.text))&set(public_anchors(report.title+' '+report.text))
    return len(common)>=2

def official_context(url):
    try: host=(urlsplit(url).hostname or '').lower().rstrip('.')
    except (ValueError,TypeError): return False
    domains=('bisp.gov.pk','pid.gov.pk','nadra.gov.pk','pta.gov.pk','sbp.org.pk','fia.gov.pk','nccia.gov.pk','ftc.gov','fbi.gov','ic3.gov','uspis.gov','scamwatch.gov.au','jazzcash.com.pk','easypaisa.com.pk','paypal.com')
    return official_traffic(url) or any(host==d or host.endswith('.'+d) for d in domains)
