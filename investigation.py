"""Case intake and bounded public research; no UI imports or private-profile lookup."""
import re
from textwrap import shorten
from urllib.parse import urlsplit, quote
from dataclasses import replace
from concurrent.futures import ThreadPoolExecutor, as_completed
import requests
from knowledge import Report, N, entity, build, infer, GENERIC_DOMAINS, is_generic_domain
from sources import search, extract_ai, extract_local, read_public_source, source_link, domain_candidate, campaign_names
from ai_client import routed_chat, DEFAULT_MODEL, SECOND_MODEL, interpretation
from vision import read_screenshots
from case_context import topics, places, TOPIC_TERMS, report_context, retry_queries, verification_targets, public_anchors, official_context, financial_providers, FINANCIAL_PROVIDERS
import json

PUBLIC_TOPICS = {
    'fake_job': 'job recruitment fraud',
    'advance_fee': 'advance fee fraud',
    'impersonation': 'impersonation scam',
    'urgency': 'urgent payment social engineering',
    'credential_request': 'credential phishing',
    'guaranteed_returns': 'guaranteed returns investment scam',
    'fake_delivery': 'parcel delivery phishing',
    'investment': 'investment fraud', 'giveaway':'fake giveaway scam',
    'crypto_casino':'crypto casino fake promotion', 'account_compromise':'compromised social accounts scam messages',
    'celebrity_claim':'celebrity impersonation', 'task_deposit':'online task deposit scam', 'download_request':'malicious download scam',
}

def public_domain(value):
    if not value.strip(): return ''
    raw=value.strip()
    try:
        u=urlsplit(raw if '://' in raw else 'https://'+raw)
        host=(u.hostname or '').lower().rstrip('.')
        if u.scheme not in ('http','https') or u.username or u.password or u.port is not None:
            raise ValueError()
        if not domain_candidate(host) or host.endswith(('.local','.internal','.example','.localhost','.test','.invalid')) or is_generic_domain(host):
            raise ValueError()
    except ValueError:
        raise ValueError('Enter a specific public website domain, not a social platform or private address.') from None
    return host

def redact(text):
    text=re.sub(r'\b[\w.+-]+@[\w.-]+\.[A-Za-z]{2,}\b','[email removed]',text)
    text=re.sub(r'(?<!\w)\+?\d[\d ().-]{7,}\d(?!\w)','[number removed]',text)
    return text

def transcribe(images,key,model,fallback=None,notify=None):
    return redact(read_screenshots(images,key,model,fallback,notify))[:10000]

def domain_reputation(domain,key):
    domain=public_domain(domain)
    if not domain or not key: return None
    res=requests.get('https://www.virustotal.com/api/v3/domains/'+quote(domain,safe=''),headers={'x-apikey':key},timeout=(10,40))
    res.raise_for_status()
    attrs=res.json()['data']['attributes']; stats=attrs.get('last_analysis_stats')
    if not isinstance(stats,dict) or not any(k in stats for k in ('malicious','suspicious','harmless','undetected')):
        raise ValueError('No completed reputation analysis is available.')
    return {'domain':domain,'malicious':int(stats.get('malicious',0)),
            'suspicious':int(stats.get('suspicious',0)), 'harmless':int(stats.get('harmless',0)),
            'undetected':int(stats.get('undetected',0)), 'reputation':attrs.get('reputation'),
            'last_analysis_date':attrs.get('last_analysis_date')}

SOCIAL_SITES={'Reddit':'reddit.com','Facebook':'facebook.com','Instagram':'instagram.com','YouTube':'youtube.com','X':'x.com','TikTok':'tiktok.com'}

def research_queries(case, domain, community, plan=None):
    # AI chooses among safe public vocabulary; free-form private evidence is never searched.
    local=extract_local(Report('query','Query',case.text))
    candidates=set(case.tactics)|set(local.tactics)
    priority=['giveaway','crypto_casino','account_compromise','task_deposit','credential_request','fake_job','advance_fee','impersonation','investment','urgency','download_request','fake_delivery','guaranteed_returns','celebrity_claim']
    names=campaign_names(case.text)
    chosen=[k for k in (plan or {}).get('topics',[]) if isinstance(k,str) and k in candidates and k in PUBLIC_TOPICS]
    chosen=list(dict.fromkeys(chosen+[k for k in priority if k in candidates]))[:3]
    terms=[PUBLIC_TOPICS[k] for k in chosen]
    context=topics(case.text)
    location=places(case.text)
    anchors=public_anchors(case.text)
    if not terms and not names and not domain and not context and len(anchors)<2:
        observed=set(case.platforms)|set(local.platforms)
        platform=next((p for p in ('Discord','WhatsApp','Instagram','Facebook','Telegram','Reddit','YouTube','Email','SMS') if p in observed),None)
        return [(platform+' suspicious messages scam warning official safety',False)] if platform else []
    topic=' '.join(location[:2]+names[:2]+[TOPIC_TERMS[k] for k in context[:1]]+(anchors[:3] if not context and len(anchors)>=2 else [])+terms[:2]) or 'reported scam complaints'
    if names==['MrBeast'] and 'giveaway' in candidates:
        topic='MrBeast fake giveaway impersonation'+(' crypto casino' if 'crypto_casino' in candidates else '')
    result=[(topic+' security warning',False)]
    if context:
        result.insert(0,(' '.join(location[:2]+names[:2]+[TOPIC_TERMS[context[0]],'official verification legitimate procedure']),False))
    if 'traffic_fine' in context:
        topic=' '.join(location[:2]+[TOPIC_TERMS['traffic_fine'],'scam warning'])
        result=[(topic,False),(' '.join(location[:2]+[TOPIC_TERMS['traffic_fine'],'official verification']),False)]
        if set(location)&{'Karachi','Sindh'}:
            result.insert(0,('Karachi e-challan SMS payment advisory site:karachipolice.gov.pk',False))
            result.insert(1,('Sindh e-challan official verification SMS site:sindhpolice.gov.pk',False))
    if 'benefit_notice' in context:
        result.insert(0,('Pakistan BISP 8171 payment fee fraud advisory site:bisp.gov.pk',False))
        result.insert(1,('Pakistan BISP 8171 fake payment messages advisory',False))
    if 'banking' in context:
        for name in reversed(financial_providers(case.text)):
            result.insert(0,(name+' fraud prevention OTP PIN official support site:'+FINANCIAL_PROVIDERS[name][1],False))
    if domain: result.insert(0,('"'+domain+'" scam reviews complaints',False))
    if community:
        observed=set(case.platforms)|set(local.platforms)
        suggested=[x for x in (plan or {}).get('platforms',[]) if isinstance(x,str) and x in SOCIAL_SITES]
        platforms=list(dict.fromkeys([x for x in SOCIAL_SITES if x in observed]+suggested+['Reddit','Facebook','Instagram','YouTube','X']))
        if 'Discord' in observed: result.append((topic+' Discord compromised accounts',False))
        for platform in platforms[:5]:
            result.append((topic+' site:'+SOCIAL_SITES[platform],False))
    return list(dict.fromkeys(result))[:8]

def plan_research(case,key,model,fallback,emit):
    local=extract_local(Report('query','Query',case.text))
    topics=sorted((set(case.tactics)|set(local.tactics))&set(PUBLIC_TOPICS))
    if not topics: return {}
    payload={'observed_topics':topics,'public_brands':campaign_names(case.text),
             'observed_platforms':sorted(set(case.platforms)|set(local.platforms)),
             'available_platforms':list(SOCIAL_SITES)}
    instruction=('Choose the most diagnostic scam topics and up to three relevant public platforms for searching. '
                 'Return a JSON array containing one object with topics and platforms, selected only from the supplied lists. No other fields.')
    try:
        value,_=routed_chat(key,model,instruction,json.dumps(payload),max_tokens=350,fallback=fallback,
                            notify=lambda m:emit(m),json_output=True)
        item=value[0] if value and isinstance(value[0],dict) else {}
        return {k:item[k] for k in ('topics','platforms') if isinstance(item.get(k),list)}
    except (requests.RequestException,ValueError,KeyError,TypeError,IndexError): return {}

BACKGROUND='Background / unmatched'
VERIFICATION='Topic verification / context only'
def relevance(case,report):
    """Separate contextual research from evidence of a matching scam pattern."""
    case_domains={d.removeprefix('www.') for d in case.domains if not is_generic_domain(d)}
    report_domains={d.removeprefix('www.') for d in report.domains}
    context=report_context(case,report)
    if context and official_context(report.source): return VERIFICATION
    if case_domains&report_domains: return 'Shared website'
    common=set(case.campaigns)&set(report.campaigns)
    shared=set(case.tactics)&set(report.tactics)
    diagnostic={'giveaway','crypto_casino','task_deposit','advance_fee','credential_request','fake_job','fake_delivery','download_request','investment','account_compromise'}
    expected=set(topics(case.text))
    # The same channel (e.g. SMS), or generic payment/credential words, cannot bridge unrelated subjects.
    if expected and not context: return BACKGROUND
    if context and not expected: return VERIFICATION
    if common and shared&diagnostic: return 'Same brand + warning signs'
    if context and shared&diagnostic: return 'Similar warning signs'
    if not expected and not public_anchors(case.text) and shared&{'giveaway','crypto_casino','task_deposit','fake_job','fake_delivery','investment','account_compromise','download_request'}:
        return 'Similar warning signs'
    if context: return VERIFICATION
    return BACKGROUND

def reasoning_match(case,report):
    return relevance(case,report) not in (BACKGROUND,VERIFICATION)


def investigate(story, domain='', fire_key='', gem_key='', model=DEFAULT_MODEL,
                research=False, community=False, vt_key='', second_key='', second_model=SECOND_MODEL, progress=None, images=()):
    emit=progress or (lambda message,source=None,stage=None: None)
    if gem_key and not re.fullmatch(r'[A-Za-z0-9._/-]{1,100}',model):
        raise ValueError('Invalid Gemini model.')
    domain=public_domain(domain)
    clean=redact(story.strip())[:10000]
    if not clean and not domain and not images: raise ValueError('Describe the incident, attach a screenshot, or supply a public website.')
    if domain: clean += '\nWebsite submitted for review: '+domain
    emit('Reading submitted evidence',stage='evidence')
    warnings=[]; records=[]; queries=[]; reputation=None
    secondary=(second_key,second_model) if second_key and gem_key else None
    primary=(gem_key,model) if gem_key else None
    notify=lambda message:emit(message)
    image_read=False
    if images:
        emit('Reading '+str(len(images))+' attached screenshot(s)',stage='evidence')
        try:
            transcript=transcribe(images,gem_key,model,fallback=secondary,notify=notify)
            clean=(clean+'\n\nScreenshot evidence (machine-read; verify against original):\n'+transcript).strip()
            image_read=True
            emit('Screenshot evidence extracted',stage='evidence')
        except (requests.RequestException,ValueError,KeyError,IndexError,TypeError) as exc:
            if not clean.strip():
                raise ValueError('No readable screenshot evidence. Upload a clearer image or paste the original message.') from None
            warnings.append('Screenshot could not be read; investigation uses submitted text or website only.')
    case=extract_local(Report('C01','Submitted evidence',clean,source_kind='Submitted screenshot and text' if image_read else 'Submitted text'))
    if gem_key:
        try:
            case=extract_ai([Report(case.id,case.title,case.text,source_kind=case.source_kind)],gem_key,model,fallback=secondary,notify=notify)[0]
            extract_local(case, preserve_method=True)
            if domain: case.domains[domain]=domain
        except (requests.RequestException, ValueError, KeyError, IndexError, TypeError):
            warnings.append('AI could not extract the submitted evidence; keyword extraction used.')
    if not domain:
        possible=[]
        for name in case.domains:
            try:
                if not is_generic_domain(name): possible.append(public_domain(name))
            except ValueError: pass
        if len(set(possible))==1:
            domain=possible[0]
            emit('Website identified in submitted evidence · '+domain,stage='evidence')
        elif len(set(possible))>1:
            warnings.append('Several website spellings were detected. Enter the exact destination in the website field to request a reputation check; none was selected automatically.')
    if research and not fire_key:
        warnings.append('Public research unavailable: Firecrawl is not configured.')
    if research and fire_key:
        seen=set()
        plan={}
        if gem_key:
            emit('Planning targeted public research',stage='search')
            plan=plan_research(case,gem_key,model,secondary,emit)
        planned=research_queries(case,domain,community,plan)
        if not planned:
            warnings.append('No specific searchable clues were identified. Add the message text or website.')
            emit('No usable search clues',stage='search')
        with ThreadPoolExecutor(max_workers=3) as pool:
            def execute(query,reddit):
                emit('Searching '+query,stage='search')
                return search(query,fire_key,reddit,limit=3 if 'site:' in query else 5)
            jobs={}
            for query,reddit in planned:
                queries.append(query+(' (Reddit)' if reddit else ''))
                jobs[pool.submit(execute,query,reddit)]=query
            collected={}
            for job in as_completed(jobs):
                try:
                    batch=job.result()
                    collected[jobs[job]]=batch
                    for row in batch:
                        if row.source in seen: continue
                        seen.add(row.source)
                        emit('Found '+(urlsplit(row.source).hostname or 'public source'),row,stage='search')
                except (requests.RequestException,ValueError,KeyError,TypeError):
                    emit('Search unavailable · continuing with other sources')
                    warnings.append('A public search failed or was rate-limited. Results may be incomplete.')
        seen.clear(); by_url={}
        for query,_ in planned:
            for row in collected.get(query,[]):
                if row.source in by_url:
                    prior=by_url[row.source]
                    if row.published and (not prior.published or ('approximate' in prior.date_origin and 'approximate' not in row.date_origin)):
                        prior.published,prior.date_origin=row.published,row.date_origin
                    continue
                seen.add(row.source)
                prior=replace(row,id='R'+str(len(records)+1).zfill(2))
                by_url[row.source]=prior; records.append(prior)
        if (topics(case.text) or len(public_anchors(case.text))>=2) and not any(report_context(case,r) for r in records):
            emit('No contextual sources yet · refining search',stage='search')
            for query,reddit in retry_queries(case):
                if query in queries: continue
                queries.append(query)
                try:
                    for row in search(query,fire_key,reddit,limit=5):
                        if row.source in seen: continue
                        seen.add(row.source); records.append(replace(row,id='R'+str(len(records)+1).zfill(2)))
                        emit('Found '+(urlsplit(row.source).hostname or 'public source'),row,stage='search')
                except (requests.RequestException,ValueError,KeyError,TypeError):
                    warnings.append('A refined public search failed; available sources retained.')
        blocked={d for d in case.domains if not is_generic_domain(d)}
        if domain: blocked.add(domain)
        if not any(report_context(case,r) and official_context(r.source) for r in records):
            for title,url in verification_targets(case):
                if url in seen or not source_link(url,blocked): continue
                if not official_context(url) and any(report_context(case,r) for r in records): continue
                candidate=Report('R'+str(len(records)+1).zfill(2),title,'',url)
                emit('Checking public reference · '+(urlsplit(url).hostname or 'source'),stage='search')
                try:
                    read_public_source(candidate,fire_key,blocked)
                except (requests.RequestException,ValueError,KeyError,TypeError): continue
                if not candidate.text.strip() or not report_context(case,candidate): continue
                seen.add(url); records.append(candidate)
                emit('Found '+(urlsplit(url).hostname or 'public source'),candidate,stage='search')
                if sum(report_context(case,r) for r in records)>=2: break
        host_counts={}
        for row in records:
            host=(urlsplit(row.source).hostname or '').removeprefix('www.')
            host_counts[host]=host_counts.get(host,0)+1
            row._rank=host_counts[host]
        records=sorted(records,key=lambda r:(not report_context(case,r),not official_context(r.source) if report_context(case,r) else True,r._rank))[:14]
        # Never fetch a case indicator; preserve excerpts if a provider cannot read a page.
        blocked={d for d in case.domains if not is_generic_domain(d)}
        if domain: blocked.add(domain)
        eligible=[r for r in records if not r.source_kind.startswith('Article passage') and source_link(r.source,blocked)]
        articles=[]; social=[]; read_hosts=set()
        for row in eligible:
            host=(urlsplit(row.source).hostname or '').removeprefix('www.')
            is_social=any(host==site or host.endswith('.'+site) for site in SOCIAL_SITES.values())
            if is_social:
                if not row.published and len(social)<3: social.append(row)
            elif host not in read_hosts and len(articles)<3:
                articles.append(row); read_hosts.add(host)
        def read_one(row):
            host=urlsplit(row.source).hostname or ''
            emit('Reading public source · '+host,stage='articles')
            try:
                read_public_source(row,fire_key,blocked)
                if row.published: emit('Recovered publication date · '+host)
                elif row.source_kind.startswith('Article passage'): emit('Read public source · '+host)
            except (requests.RequestException,ValueError,KeyError,TypeError):
                emit('Source unavailable · retaining search excerpt · '+host)
        with ThreadPoolExecutor(max_workers=3) as pool:
            list(pool.map(read_one,articles+social))
        # At most two additional, relevant pages for date recovery; keep existing evidence unchanged.
        if len({r.published for r in records if r.published})<2:
            attempted={r.id for r in articles+social}
            date_candidates=[r for r in eligible if r.id not in attempted and not r.published and report_context(case,r) and not any((urlsplit(r.source).hostname or '')==site or (urlsplit(r.source).hostname or '').endswith('.'+site) for site in SOCIAL_SITES.values())]
            def recover_date(row):
                candidate=replace(row)
                read_one(candidate)
                if candidate.published: row.published,row.date_origin=candidate.published,candidate.date_origin
            with ThreadPoolExecutor(max_workers=2) as pool:
                list(pool.map(recover_date,date_candidates[:2]))
        if records and gem_key:
            emit('Comparing public excerpts with the submitted case',stage='analysis')
            preferred=secondary or primary
            backup=primary if secondary else None
            failures=0
            for i in range(0,len(records),3):
                batch=records[i:i+3]
                if failures>=2:
                    records[i:i+3]=[extract_local(r) for r in batch]
                    continue
                emit('Extracting public evidence '+str(i+1)+'–'+str(i+len(batch))+' of '+str(len(records)))
                try: records[i:i+3]=extract_ai(batch,*preferred,fallback=backup,notify=notify)
                except (requests.RequestException, ValueError, KeyError, IndexError, TypeError):
                    failures+=1
                    warnings.append('Some public excerpts could not be analyzed by either AI route; keyword extraction used for those excerpts.')
                    records[i:i+3]=[extract_local(r) for r in batch]
        else: records=[extract_local(r) for r in records]
        if (topics(case.text) or len(public_anchors(case.text))>=2) and not any(report_context(case,r) or reasoning_match(case,r) for r in records):
            warnings.append('No subject-specific public evidence was recovered after refined research. Background sources are not verification; use an independently located official channel.')
    if domain and not vt_key:
        warnings.append('Domain reputation unavailable: VirusTotal is not configured.')
    if domain and vt_key:
        emit('Checking domain reputation with VirusTotal',stage='reputation')
        try: reputation=domain_reputation(domain,vt_key)
        except (requests.RequestException, ValueError, KeyError, TypeError):
            warnings.append('VirusTotal report unavailable. No reputation conclusion was inferred.')
    if domain: case.domains[domain]=domain
    emit('Evidence collected · applying formal inference rules',stage='graph')
    return [case]+records, reputation, queries, list(dict.fromkeys(warnings))


def assessment(graph, case_id):
    a=entity('report',case_id)
    patterns=sorted(str(x) for x in graph.objects(a,N.warningPattern))
    matches=list(graph.objects(a,N.publicPatternMatch))
    domains=list(graph.objects(a,N.publicDomainMatch))
    flag=any(graph.objects(a,N.reputationFlag))
    caution=any(graph.objects(a,N.cautionRecommended))
    status='Precaution advised' if caution else 'Unresolved'
    account_review=any(graph.objects(a,N.accountSecurityReview))
    steps=['Do not send money, share credentials, install software or open links from the message.', 'Verify the offer through the organization’s official website or a separate trusted channel.']
    if account_review or any('giveaway' in p.lower() for p in patterns):
        steps.extend(['Contact the sender through a separate channel; do not assume their account is safe or that they sent the message.', 'If your account may be compromised, use a clean device to change your password, revoke unfamiliar sessions and connected apps, enable MFA, and report the incident to the platform.', 'If you downloaded an attachment, disconnect the affected device if appropriate and run a reputable security scan before signing in again.'])
    steps.append('If you already paid, contact your bank or payment provider promptly; preserve evidence and report the incident.')
    return {'status':status,'patterns':patterns,'public_matches':len(matches),
            'domain_matches':len(domains),'brand_pattern_matches':len(list(graph.objects(a,N.publicBrandPattern))),'reputation_flag':flag,'next_steps':steps,'account_review':account_review,
            'action':('Do not send money or share credentials. Verify independently through an official channel.' if caution else
                      'Evidence is insufficient to establish safety or fraud. Verify independently before proceeding.')}


def local_explanation(case,finding,matched,verification):
    """Explain the current evidence without AI or additional inference."""
    sources=sorted(verification,key=lambda r:not official_context(r.source))+list(matched)
    subjects=[TOPIC_TERMS[t] for t in topics(case.text)] or public_anchors(case.text)
    subject=' / '.join(subjects[:2]) or 'the submitted scenario'
    summary=f"For {subject}, {len(verification)} verification source(s) and {len(matched)} report(s) selected for reasoning are available. "
    if finding['patterns']:
        summary+='Formal warning patterns: '+', '.join(finding['patterns'])+'. '
    summary+=finding['action']
    signals=[]
    for r in sources[:5]:
        excerpt=' '.join(r.text.split())
        if excerpt:
            signals.append(f'{r.id} · {r.title[:100]} — '+shorten(excerpt,360,placeholder='…'))
    return {'summary':summary,'signals':signals,'sources':[r.id for r in sources[:5]],
            'unknown':'Public reports and excerpts cannot authenticate the specific message, sender or payment destination. Contextual sources are not proof of fraud.',
            'steps':finding['next_steps'],'local':True}


def full_investigation(story,domain,fire,gem,model,vt,second,second_model,images,progress):
    reports,rep,queries,warnings=investigate(story,domain,fire,gem,model,True,True,vt,second,second_model,progress,images)
    case=reports[0]
    matched=[r for r in reports[1:] if reasoning_match(case,r)]
    verification=[r for r in reports[1:] if relevance(case,r)==VERIFICATION]
    graph,_=infer(build([case]+matched,case_id=case.id,reputation=rep))
    finding=assessment(graph,case.id)
    note=''
    if gem:
        progress('Preparing the evidence-based answer',stage='summary')
        try:
            note=interpretation(second or gem,second_model if second else model,case,finding,matched+verification,
                                fallback=(gem,model) if second else None,verification_ids={r.id for r in verification})
        except (requests.RequestException,ValueError,KeyError,IndexError,TypeError):
            warnings.append('AI explanation unavailable; showing a local evidence-based assessment instead.')
    if not note: note=local_explanation(case,finding,matched,verification)
    return reports,rep,queries,warnings,note
