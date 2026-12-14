"""Presentation of the executable SPARQL rules as quantified logical schemas.
Unary predicates abbreviate RDF properties whose object is the Boolean true.
No additional inference rules are executed here.
"""
RULE_NOTATION={
    'R1': (
        [r'\forall a,b,t:\;\begin{aligned}&UsesTactic(a,t)\land UsesTactic(b,t)\\ &\land LexBefore(a,b)\\ &\rightarrow SimilarPattern(a,b)\end{aligned}'],
        'If two distinct reports use the same tactic, derive a similar-pattern relationship. LexBefore stores each pair once in lexical URI order. Similarity does not identify a common scammer.'),
    'R2': (
        [r'\forall a,b,d:\;\begin{aligned}&MentionsDomain(a,d)\land MentionsDomain(b,d)\\ &\land ReviewedIndicator(d)\land LexBefore(a,b)\\ &\rightarrow SharedIndicator(a,b)\end{aligned}'],
        'If two distinct reports mention a human-reviewed case-specific domain, derive a shared indicator. LexBefore avoids reversed duplicates.'),
    'R3': (
        [r'\forall a,b:\;\begin{aligned}&SimilarPattern(a,b)\land SharedIndicator(a,b)\\ &\land IndependentOf(a,b)\\ &\rightarrow PossibleAssociation(a,b)\end{aligned}'],
        'A possible association requires all three premises: shared tactic, reviewed common domain, and confirmed independent reports. It remains an investigation lead, not proof of common ownership.'),
    'R4': (
        [r'\forall a,b:\;\begin{aligned}&PossibleAssociation(a,b)\\ &\rightarrow NeedsReview(a)\land NeedsReview(b)\end{aligned}'],
        'Both reports in a possible association require human review. This conclusion is derived from R3.'),
    'R5': (
        [r'\forall a,x,y,p:\;\begin{aligned}&SubmittedCase(a)\land UsesTactic(a,x)\\ &\land UsesTactic(a,y)\land WarningPair(x,y,p)\\ &\rightarrow WarningPattern(a,p)\end{aligned}'],
        'A submitted case receives a warning pattern when it contains both tactics from one of the seven configured combinations below. WarningPair abbreviates the VALUES table in the executable rule.'),
    'R6': (
        [r'\forall a,b:\;\begin{aligned}&SubmittedCase(a)\land PublicReport(b)\\ &\land (SimilarPattern(a,b)\lor SimilarPattern(b,a))\\ &\rightarrow PublicPatternMatch(a,b)\end{aligned}'],
        'The submitted case is linked to a public report when R1 found a shared tactic in either stored direction. The match is contextual similarity, not confirmation of fraud.'),
    'R7': (
        [r'\forall a,b,d:\;\begin{aligned}&SubmittedCase(a)\land PublicReport(b)\\ &\land MentionsDomain(a,d)\land MentionsDomain(b,d)\\ &\rightarrow PublicDomainMatch(a,b)\end{aligned}'],
        'A common domain mention between the case and a public report is recorded even without human review. It is weaker than R2 and does not establish an association.'),
    'R8': (
        [r'\forall a,d,m,s:\;\begin{aligned}&SubmittedCase(a)\land CheckedDomain(a,d)\\ &\land MaliciousDetections(d,m)\land SuspiciousDetections(d,s)\\ &\land (m>0\lor s>0)\\ &\rightarrow ReputationFlag(a)\end{aligned}'],
        'If the checked domain has at least one malicious or suspicious vendor detection, derive a reputation flag. Zero detections do not imply safety.'),
    'R9': (
        [r'\forall a:\;\begin{aligned}&SubmittedCase(a)\land ((\exists p\,WarningPattern(a,p))\\ &\lor ReputationFlag(a))\\ &\rightarrow CautionRecommended(a)\end{aligned}'],
        'A combined warning pattern or a reputation flag is sufficient to recommend precaution. Absence of this conclusion does not establish legitimacy.'),
    'R10': (
        [r'\forall a:\;\begin{aligned}&SubmittedCase(a)\land UsesTactic(a,\mathrm{account\_compromise})\\ &\rightarrow AccountSecurityReview(a)\end{aligned}'],
        'Reported account compromise triggers advice to review account security. This does not confirm that the account was actually compromised.'),
    'R11': (
        [r'\forall a,b,c,t:\;\begin{aligned}&SubmittedCase(a)\land PublicReport(b)\\ &\land MentionsBrand(a,c)\land MentionsBrand(b,c)\\ &\land UsesTactic(a,t)\land UsesTactic(b,t)\\ &\rightarrow PublicBrandPattern(a,b)\end{aligned}'],
        'When the case and public report share both a public brand mention and a tactic, derive a shared-brand pattern. A genuine brand is not thereby implicated.'),
}
WARNING_PAIRS=[
    ('AdvanceFee','FakeJob','AdvanceFeeRecruitment'),
    ('Urgency','CredentialRequest','UrgentCredentialRequest'),
    ('GuaranteedReturns','Investment','GuaranteedReturnInvestment'),
    ('Giveaway','CelebrityClaim','CelebrityGiveawayLure'),
    ('Giveaway','CryptoCasino','CryptoCasinoGiveawayLure'),
    ('Giveaway','AccountCompromise','CompromisedAccountGiveaway'),
    ('FakeJob','TaskDeposit','TaskDepositScheme'),
]
def warning_formula(a,b,p):
    return r'\forall x:\;\begin{aligned}&SubmittedCase(x)\land '+a+r'(x)\land '+b+r'(x)\\ &\rightarrow '+p+r'(x)\end{aligned}'
