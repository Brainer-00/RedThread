"""Evidence-backed RDF facts and forward-chaining Horn-style graph rules."""
from dataclasses import dataclass, field
from urllib.parse import quote, urlparse
import re
from rdflib import Graph, Namespace, RDF, RDFS, Literal

N = Namespace('https://redthread.example/ontology/')
TACTICS = {
    'advance_fee': 'Advance fee', 'impersonation': 'Impersonation',
    'urgency': 'Artificial urgency', 'credential_request': 'Credential request',
    'guaranteed_returns': 'Guaranteed returns', 'fake_job': 'Fake job offer',
    'fake_delivery': 'Fake delivery', 'investment': 'Investment solicitation',
    'giveaway': 'Prize or giveaway lure', 'crypto_casino': 'Crypto casino promotion',
    'account_compromise': 'Reported account compromise', 'celebrity_claim': 'Celebrity endorsement claim',
    'task_deposit': 'Deposit to unlock tasks', 'download_request': 'Download request',
}
PLATFORMS = {'WhatsApp', 'Telegram', 'Email', 'SMS', 'Facebook', 'Instagram', 'Reddit', 'Discord', 'YouTube', 'X'}
DOMAIN = re.compile(r'(?<![@\w.-])(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+(?:[a-z]{2,24})(?![\w-]|\.[\w])', re.I)

@dataclass
class Report:
    id: str
    title: str
    text: str
    source: str = ''
    tactics: dict = field(default_factory=dict)  # label -> evidence quote
    domains: dict = field(default_factory=dict)
    platforms: dict = field(default_factory=dict)
    method: str = 'manual'
    source_kind: str = 'Search excerpt'
    published: str = ''  # ISO publication date supplied by the source/provider
    date_origin: str = ''
    campaigns: dict = field(default_factory=dict)


def entity(kind, name):
    return N[f'{kind}/{quote(str(name), safe="")}']


GENERIC_DOMAINS = {'whatsapp.com','facebook.com','instagram.com','reddit.com','telegram.org','t.me','google.com','gmail.com','youtube.com','microsoft.com','apple.com','x.com','twitter.com','discord.com','discord.gg','tiktok.com'}

def is_generic_domain(value):
    host=str(value).lower().rstrip('.').removeprefix('www.')
    return any(host==d or host.endswith('.'+d) for d in GENERIC_DOMAINS)


def build(reports, reviewed_domains=(), independent_pairs=(), case_id=None, reputation=None):
    g = Graph(); g.bind('rt', N)
    for cls in ('Report', 'Tactic', 'Domain', 'Platform', 'Evidence', 'Source', 'Campaign'):
        g.add((N[cls], RDF.type, RDFS.Class))
    def add_node(node, typ, label):
        g.add((node, RDF.type, N[typ])); g.add((node, RDFS.label, Literal(label)))
    for r in reports:
        node = entity('report', r.id)
        add_node(node, 'Report', r.id + ' · ' + r.title)
        if r.id == case_id:
            g.add((node, N.submittedCase, Literal(True)))
        elif r.source.startswith(('https://','http://')):
            g.add((node, N.publicReport, Literal(True)))
        if r.published:
            g.add((node, N.publicationDate, Literal(r.published)))
        if r.source:
            src = entity('source', r.source)
            add_node(src, 'Source', urlparse(r.source).hostname or 'Demo source')
            g.add((node, N.reportedBy, src))
        for entries, kind, pred in ((r.tactics,'Tactic','usesTactic'), (r.domains,'Domain','mentionsDomain'), (r.platforms,'Platform','mentionsPlatform'), (r.campaigns,'Campaign','mentionsBrand')):
            for name, evidence in entries.items():
                if not evidence or evidence not in r.text: continue
                target = entity(kind.lower(), name)
                add_node(target, kind, TACTICS.get(name, name) if kind == 'Tactic' else name)
                g.add((node, N[pred], target))
                ev = entity('evidence', f'{r.id}:{pred}:{name}')
                add_node(ev, 'Evidence', 'Source excerpt')
                g.add((ev, N.supportsReport, node)); g.add((ev, N.supportsEntity, target))
                g.add((ev, N.quote, Literal(evidence)))
    if case_id:
        for r in reports:
            if r.id!=case_id and r.source.startswith(('https://','http://')):
                g.add((entity('report',case_id),N.retrievedReport,entity('report',r.id)))
    # Only human-reviewed, case-specific domains count as stronger evidence.
    for domain in reviewed_domains:
        if is_generic_domain(domain): continue
        node = entity('domain', domain)
        if (node, RDF.type, N.Domain) in g: g.add((node, N.reviewedIndicator, Literal(True)))
    valid = {r.id for r in reports}
    for a, b in independent_pairs:
        if a in valid and b in valid and a != b:
            g.add((entity('report', min(a,b)), N.independentOf, entity('report', max(a,b))))
    if reputation and case_id in valid:
        d = entity('domain', reputation['domain'])
        add_node(d, 'Domain', reputation['domain'])
        g.add((entity('report', case_id), N.checkedDomain, d))
        g.add((d, N.maliciousDetections, Literal(reputation['malicious'])))
        g.add((d, N.suspiciousDetections, Literal(reputation['suspicious'])))
        g.add((d, N.reputationProvider, Literal('VirusTotal')))
    return g

def add_verification_context(g, case_id, reports, *, background=False):
    """Assert provenance-only links for context sources, not scam-pattern evidence.

    Do not mark these sources publicReport or insert their tactics/domains:
    the existing inference rules must not turn contextual relevance into fraud matches.
    """
    case = entity('report', case_id)
    if (case, RDF.type, N.Report) not in g: return g
    for report in reports:
        node = entity('report', report.id)
        if node == case or (node, RDF.type, N.Report) in g: continue
        if not background and not report.source.startswith(('https://','http://')): continue
        g.add((node, RDF.type, N.Report))
        g.add((node, RDFS.label, Literal(report.id + ' · ' + report.title)))
        g.add((node, N.backgroundSource if background else N.verificationSource, Literal(True)))
        g.add((case, N.retrievedReport if background else N.contextVerification, node))
        if report.published: g.add((node, N.publicationDate, Literal(report.published)))
        if report.source:
            src = entity('source', report.source)
            g.add((src, RDF.type, N.Source))
            g.add((src, RDFS.label, Literal(urlparse(report.source).hostname or 'Demo source')))
            g.add((node, N.reportedBy, src))
    return g

# Rules are declarative graph patterns; variables are bound by SPARQL joins.
RULES = {
    'R1 · Shared tactic': '''CONSTRUCT { ?a rt:similarPattern ?b } WHERE {
      ?a rt:usesTactic ?t . ?b rt:usesTactic ?t . FILTER(STR(?a) < STR(?b)) }''',
    'R2 · Shared reviewed indicator': '''CONSTRUCT { ?a rt:sharedIndicator ?b } WHERE {
      ?a rt:mentionsDomain ?d . ?b rt:mentionsDomain ?d . ?d rt:reviewedIndicator true .
      FILTER(STR(?a) < STR(?b)) }''',
    'R3 · Corroborated association': '''CONSTRUCT { ?a rt:possibleAssociation ?b } WHERE {
      ?a rt:similarPattern ?b ; rt:sharedIndicator ?b ; rt:independentOf ?b . }''',
    'R4 · Human investigation required': '''CONSTRUCT { ?a rt:needsReview true . ?b rt:needsReview true } WHERE {
      ?a rt:possibleAssociation ?b . }''',
    'R5 · Combined warning signs': '''CONSTRUCT { ?a rt:warningPattern ?pattern } WHERE {
      ?a rt:submittedCase true ; rt:usesTactic ?x ; rt:usesTactic ?y .
      VALUES (?x ?y ?pattern) {
        (<https://redthread.example/ontology/tactic/advance_fee> <https://redthread.example/ontology/tactic/fake_job> "Advance-fee recruitment")
        (<https://redthread.example/ontology/tactic/urgency> <https://redthread.example/ontology/tactic/credential_request> "Urgent credential request")
        (<https://redthread.example/ontology/tactic/guaranteed_returns> <https://redthread.example/ontology/tactic/investment> "Guaranteed-return investment")
        (<https://redthread.example/ontology/tactic/giveaway> <https://redthread.example/ontology/tactic/celebrity_claim> "Celebrity giveaway lure")
        (<https://redthread.example/ontology/tactic/giveaway> <https://redthread.example/ontology/tactic/crypto_casino> "Crypto casino giveaway lure")
        (<https://redthread.example/ontology/tactic/giveaway> <https://redthread.example/ontology/tactic/account_compromise> "Giveaway distributed via reportedly compromised account")
        (<https://redthread.example/ontology/tactic/fake_job> <https://redthread.example/ontology/tactic/task_deposit> "Task deposit scheme")
      } }''',
    'R6 · Public pattern match': '''CONSTRUCT { ?a rt:publicPatternMatch ?b } WHERE {
      ?a rt:submittedCase true . ?b rt:publicReport true .
      { ?a rt:similarPattern ?b } UNION { ?b rt:similarPattern ?a } }''',
    'R7 · Public domain mention': '''CONSTRUCT { ?a rt:publicDomainMatch ?b } WHERE {
      ?a rt:submittedCase true . ?b rt:publicReport true .
      ?a rt:mentionsDomain ?d . ?b rt:mentionsDomain ?d . }''',
    'R8 · Reputation signal': '''CONSTRUCT { ?a rt:reputationFlag true } WHERE {
      ?a rt:submittedCase true ; rt:checkedDomain ?d .
      ?d rt:maliciousDetections ?m ; rt:suspiciousDetections ?s . FILTER(?m > 0 || ?s > 0) }''',
    'R10 · Account security review': '''CONSTRUCT { ?a rt:accountSecurityReview true } WHERE {
      ?a rt:submittedCase true ; rt:usesTactic <https://redthread.example/ontology/tactic/account_compromise> . }''',
    'R11 · Shared public brand and tactic': '''CONSTRUCT { ?a rt:publicBrandPattern ?b } WHERE {
      ?a rt:submittedCase true ; rt:mentionsBrand ?brand ; rt:usesTactic ?t .
      ?b rt:publicReport true ; rt:mentionsBrand ?brand ; rt:usesTactic ?t .
    }''',
    'R9 · Precaution recommendation': '''CONSTRUCT { ?a rt:cautionRecommended true } WHERE {
      ?a rt:submittedCase true .
      { ?a rt:warningPattern ?p } UNION { ?a rt:reputationFlag true } }''',
}


def infer(base):
    graph = Graph(); graph.bind('rt', N)
    for triple in base: graph.add(triple)
    derived = {}
    # Least fixed point of positive rules; each inferred triple is recorded once.
    while True:
        count = len(graph)
        for name, rule in RULES.items():
            for triple in graph.query('PREFIX rt: <https://redthread.example/ontology/>\n' + rule).graph:
                if triple not in graph:
                    graph.add(triple); derived[triple] = name
        if len(graph) == count: return graph, derived


def explain(g, a, b):
    def shared(predicate, reviewed=False):
        nodes = set(g.objects(a, predicate)) & set(g.objects(b, predicate))
        if reviewed: nodes = {n for n in nodes if (n, N.reviewedIndicator, Literal(True)) in g}
        return sorted(str(g.value(n, RDFS.label)) for n in nodes)
    return {'Shared tactics': shared(N.usesTactic), 'Reviewed domains': shared(N.mentionsDomain, True),
            'Independent reports': (a, N.independentOf, b) in g}


def demo():
    rows = [
        ('R01','Remote job registration','A WhatsApp job offer requested an advance fee via work-offer.example.', 'demo:report-a'),
        ('R02','Recruitment payment complaint','A Telegram recruiter asked for an advance fee and directed me to work-offer.example.', 'demo:report-b'),
        ('R03','Delivery impersonation','An SMS claimed a failed delivery and requested credentials at parcel-check.example.', 'demo:report-c'),
        ('R04','Another job scam report','An Email advertised a job offer and demanded an advance fee at jobs-fast.example.', 'demo:report-d'),
        ('R05','Investment solicitation','A Telegram investment pitch promised guaranteed returns.', 'demo:report-e'),
    ]
    from sources import extract_local
    return [extract_local(Report(*r)) for r in rows]
