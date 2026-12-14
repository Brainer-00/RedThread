<p align="center">
  <a href="https://redthread.streamlit.app"><img src="docs/brand-header.svg" alt="RedThread — Evidence-led scam investigation" width="820"></a>
</p>

<p align="center">
  <a href="https://redthread.streamlit.app"><img src="https://img.shields.io/badge/Live%20application-RedThread-e76666?style=flat-square" alt="Live application"></a>
  <a href="https://github.com/Brainer-00/RedThread/actions/workflows/release-checks.yml"><img src="https://github.com/Brainer-00/RedThread/actions/workflows/release-checks.yml/badge.svg" alt="Release checks"></a>
  <img src="https://img.shields.io/badge/Python-3.12-3776AB?style=flat-square&logo=python&logoColor=white" alt="Python 3.12">
  <img src="https://img.shields.io/badge/Knowledge%20representation-RDF%20%2B%20SPARQL-5b7d9f?style=flat-square" alt="RDF and SPARQL">
</p>

# RedThread

RedThread is a university cybersecurity and Knowledge Representation & Reasoning project. It investigates suspicious messages, screenshots and websites by combining AI-based evidence extraction, public-source research, an RDF knowledge base and 11 symbolic inference rules.

**[Launch the live application](https://redthread.streamlit.app)** · [How to run locally](#run-locally) · [Architecture](#architecture)

## Application preview

### Investigation workspace

Submit a message or screenshot and optionally a website. The configured services automatically analyze evidence, search public reports and check domain reputation when applicable.

![RedThread public evidence submission workspace](docs/screenshots/investigation.png)

### Relationship graph and evidence inspector

Explore submitted evidence, reported tactics and source relationships. Select a node to inspect its supporting evidence and original source. This screenshot uses the built-in synthetic example case; it does not represent a verified real-world incident.

![RedThread interactive relationship graph and evidence inspector](docs/screenshots/relationship-graph.png)

## Core capabilities

- Multimodal evidence intake with local OCR fallback.
- Public-source research through Firecrawl, including indexed social media posts.
- Read-only VirusTotal domain reputation lookup.
- Explainable RDF/SPARQL reasoning with evidence withdrawal.
- Interactive graph, source inspector, publication activity analytics and RDF/Turtle export.

## How it works

1. Submit a redacted message, up to three screenshots, or a public website.
2. Gemini extracts evidence; GLM provides a second AI route. Local Tesseract OCR handles screenshot text when vision fails.
3. RedThread plans targeted queries and uses Firecrawl to retrieve public reports and indexed social posts. A supplied or uniquely identified public domain receives a read-only VirusTotal lookup when configured.
4. Candidate facts are represented as RDF triples with supporting excerpts and source provenance.
5. Eleven SPARQL CONSTRUCT rules apply forward chaining until no additional facts can be derived.
6. Review the structured assessment, recommended actions, source links, relationship graph and publication analytics. Adjust evidence selections to recompute inference or export the knowledge graph as Turtle.

The **Example case** provides a synthetic, no-key walkthrough of the reasoning engine.

## Technology stack

| Component | Implementation |
| --- | --- |
| Application | Python, Streamlit |
| Evidence analysis | APINex (Gemini 4 Hydrogen, GLM-5.3 Flash), Pillow, Tesseract |
| Public-source research | Firecrawl, Requests |
| Domain reputation | VirusTotal |
| Knowledge representation and reasoning | RDFLib, RDF, SPARQL |
| Graph and analytics | Pyvis / vis-network, Altair |
| Hosting and testing | Streamlit Community Cloud, GitHub Actions |

## Architecture

~~~text
RedThread/
├── app.py                  # Streamlit entry point
├── investigation.py        # Investigation pipeline and assessment
├── ai_client.py            # Model routing and structured response validation
├── vision.py               # Image preprocessing, vision and OCR
├── sources.py              # Public research and fact extraction
├── knowledge.py            # RDF representation and SPARQL inference
├── ui/                     # Interface, graph, analytics and admin settings
├── docs/                   # Branding and application screenshots
├── test_knowledge.py       # Knowledge and reasoning regression tests
├── test_ai_client.py       # AI, vision and fallback regression tests
├── requirements.txt        # Python dependencies
└── packages.txt            # Tesseract system dependency for Streamlit Cloud
~~~

Topic-aware research recognizes ordinary notice terminology and retries shorter queries when initial results miss the subject. For Karachi traffic notices, a small public reference directory provides fetch targets if search fails; only successfully retrieved passages become sources. Topic-aware research separates verification sources (such as official notices) from default scam-pattern evidence. Recognized public subject and locality terms guide queries; topic-specific labels require matching evidence vocabulary. All retrieved reports remain visible on the graph by default: coral solid links identify reports selected for reasoning, teal dotted links identify verification context, gray dotted links identify background or excluded reports, and violet dashed links identify inferred relations. Background and verification sources have provenance-only RDF links and cannot trigger scam-pattern rules unless explicitly selected. The graph has settling physics, drag, zoom, focus, search and a pause/resume motion control. Verification sources appear as teal dotted contextual links in the graph and as provenance-only RDF statements, without being marked as public scam-pattern evidence or entering the inference rules. The Reasoning rules tab presents quantified predicate-logic notation, English explanations and expandable executable SPARQL.

The symbolic engine computes a finite positive-rule closure using 11 SPARQL CONSTRUCT rules. These rules derive shared tactics, warning combinations, reviewed associations, public brand and domain patterns, reputation signals and precautionary recommendations. AI extracts candidate facts and explains rule-derived findings; its final explanation does not insert facts or change the formal result. Source independence and domain specificity remain human-reviewed.

### AI and research configuration

APINex uses the OpenAI-compatible endpoint at `https://api.apinex.bond/v1/chat/completions`. The primary model processes submitted evidence; the secondary model is preferred for public-excerpt analysis and the final explanation. An unavailable or invalid AI response can trigger the alternate route, and vision failures can fall back to local OCR.

Firecrawl retrieves public web and news results and indexed social posts. Source analysis is batched, with bounded retrieval of up to three publisher articles and three indexed social posts. The activity panel reports actual research events. Request read-inactivity timeouts are 120 seconds for AI, 75 for search, 65 for article retrieval (50-second provider-side budget), and 40 for VirusTotal; upstream timeouts can differ.

## Run locally

Use Python 3.12 (the version covered by the release checks). Install Tesseract OCR through your operating system's package manager for local screenshot text recognition.

~~~bash
git clone https://github.com/Brainer-00/RedThread.git
cd RedThread
python -m pip install -r requirements.txt
python -m streamlit run app.py
~~~

Local text analysis and the synthetic example case do not require API keys.

### Configure optional live services

Create `.streamlit/secrets.toml` locally, or enter these values in **Streamlit Community Cloud → App settings → Secrets** for deployment. Replace all placeholders with your own values; never commit secrets.

~~~toml
ADMIN_PASSWORD = "replace-with-a-unique-password-at-least-16-characters"
APINEX_API_KEY = "your-primary-key"
APINEX_MODEL = "free/gemini-4-hydrogen"
APINEX_API_KEY_2 = "your-secondary-key"
APINEX_MODEL_2 = "free/glm-5.3-flash"
FIRECRAWL_API_KEY = "your-firecrawl-key"
VIRUSTOTAL_API_KEY = "your-virustotal-key"
~~~

All visitors can use configured investigation services without signing in. Only administrators can view, test or change API settings. Runtime overrides last until the server restarts; persist changes through Streamlit Secrets. The two AI keys may share account-level quotas. The one-hour administrator session, login throttling, public session cooldown and three-investigation concurrency limit are lightweight safeguards, not a hard spending limit or production identity management.

## Testing

~~~bash
python test_knowledge.py
python test_ai_client.py
~~~

The [release checks](https://github.com/Brainer-00/RedThread/actions/workflows/release-checks.yml) also verify Python compilation and Streamlit startup with the synthetic example. For a manual walkthrough, select **Example case**, inspect a source node, exclude a report, compare inferred facts, and export the Turtle file.

## Limitations and privacy

- RedThread supports investigation and precautionary decisions, not definitive fraud attribution. Similar reports do not establish a common perpetrator. No calibrated scam probability is claimed.
- Zero VirusTotal detections do not establish that a website is legitimate. Publication analytics describe retrieved reports, not the number or frequency of actual fraud incidents. Missing dates are not invented.
- Public social search depends on indexed content and provider availability; the application does not access private messages or bypass platform logins.
- Redact private details before submission. AI analysis sends submitted evidence to APINex and its model provider. Inputs are held in Streamlit session state, not a project database. Search terms are limited to public research clues.
- Suspected websites are not directly opened by the application. Recognized public source links are available for inspection; other public HTTPS source links require a warning acknowledgment.

## References

[RDFLib](https://github.com/RDFLib/rdflib) · [Pyvis](https://github.com/WestHealth/pyvis) · [Streamlit](https://docs.streamlit.io/) · [Altair](https://altair-viz.github.io/) · [Tesseract](https://github.com/tesseract-ocr/tesseract) · [Firecrawl](https://docs.firecrawl.dev/features/search) · [APINex](https://apinex.bond/developers/models/chat) · [VirusTotal](https://docs.virustotal.com/reference/domain-info)

Repository branding is maintained in `docs/` and `ui/assets/`, including the reusable [social preview artwork](docs/social-preview.svg).


### Scenario regression coverage
The automated scenario suite covers Pakistani benefit, SIM and identity notices; task scams, unexpected packages and QR-code lures, rentals, invoices, romance, event tickets, recovery offers, and ordinary notification cases. Unfamiliar subjects can use bounded non-identifying public research concepts; these exploratory matches are verification context, not new inference rules. The suite also generates a screenshot and runs real local OCR with mocked research providers to test image-only intake. Live provider coverage remains variable.


The Investigate action stays enabled while typing or attaching evidence. Empty submissions are validated before calling any provider. The final release suite also verifies analytics aggregation, RDF/Turtle round-trip, public UI submission and shared-publisher inspection.
