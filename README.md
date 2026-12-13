<p align="center">
  <a href="https://redthread.streamlit.app"><img src="docs/brand-header.svg" alt="RedThread — Evidence-led scam investigation" width="820"></a>
</p>

<p align="center">
  <a href="https://redthread.streamlit.app"><img src="https://img.shields.io/badge/Live%20application-RedThread-e76666?style=flat-square" alt="Live application"></a>
  <a href="https://github.com/Brainer-00/RedThread/actions/workflows/release-checks.yml"><img src="https://github.com/Brainer-00/RedThread/actions/workflows/release-checks.yml/badge.svg" alt="Release checks"></a>
  <img src="https://img.shields.io/badge/Python-3.11%20%7C%203.12-3776AB?style=flat-square&logo=python&logoColor=white" alt="Python 3.11 or 3.12">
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

## Run locally

Python 3.11 or 3.12:

~~~bash
python -m pip install -r requirements.txt
python test_knowledge.py
python test_ai_client.py
# Install tesseract-ocr locally for the independent screenshot fallback; Cloud uses packages.txt.
python -m streamlit run app.py
~~~

## Use RedThread

1. Choose Investigation. Describe an anonymized incident or supply a public website.
2. Upload up to three redacted screenshots and/or describe the incident, then click Investigate. The button automatically uses configured AI and Firecrawl services. It displays a privacy notice before submission.
3. The AI interprets screenshots, with independent Tesseract local text recognition as a fallback, extracts facts and chooses public research topics; Firecrawl searches news, web and publicly indexed social posts, with bounded article retrieval. No private social media access.
4. A submitted or uniquely identified public domain automatically receives a read-only VirusTotal lookup when configured. The automatic structured answer follows symbolic reasoning. Invalid model output is rejected; failed image recognition never produces a fake text-only investigation.
5. Explore the graph, evidence, assessment and inferred relationships. Use evidence controls to remove reports or confirm independence. Export RDF/Turtle or inspect the rules.
6. Example case provides a no-key synthetic dataset.

Original favicon colors are loaded only for a fixed list of public platforms and recognized publishers, with local SVG fallbacks. No arbitrary suspicious website logo URLs are fetched.

No keys are committed or required for local text analysis. Do not upload private or identifying details. Screenshots and text sent to APINex and its model provider leave the application; review and redact them before use. User inputs are held in Streamlit session state, not a project database. Search excerpts and selected public article passages are unverified claims. Up to three allowlisted publisher articles and three indexed social posts are read through Firecrawl, with a search-excerpt fallback; suspected websites are never visited. Known public reporting and official help sources have clickable links in the graph and source tab. Other public HTTPS report URLs require an explicit warning acknowledgment; suspected destinations are not linked. The graph uses stable case-centered rings, short report titles and an optional full inferred-edge view.

## AI gateway

Gemini 4 Hydrogen handles submitted evidence; GLM-5.3 Flash is the preferred public-excerpt and explanation model. Vision availability depends on the gateway; local Tesseract is used when both routes fail to read an image. A failed request can retry once on the other configured route. Source analysis is batched into groups of three. Model IDs and both keys are set in server secrets. The primary and secondary keys may share provider quotas if issued under the same account. Firecrawl performs search and bounded article retrieval; models only interpret evidence. The app reports actual progress events, source titles and publisher icons as sources arrive. Unrequested stages are marked as skipped, and the graph stage completes only after inference. Request read-inactivity timeouts are 120 seconds for APINex, 75 seconds for Firecrawl search, 65 seconds for public article retrieval (50-second provider-side scrape budget), and 40 seconds for VirusTotal. A timeout can still occur upstream; existing fallback and evidence preservation remain in place. These are per-request limits, not a total investigation deadline.


APINex uses the OpenAI-compatible https://api.apinex.bond/v1/chat/completions endpoint. Set the model ID to a vision-enabled Gemini model listed in your account. The default is free/gemini-4-hydrogen; model access depends on your account. Administrators can use Test AI connection to verify configuration. Screenshots require a vision-capable model. The automatic AI interpretation receives only the current case, selected source excerpts, and rule results. It never inserts assertions or changes the assessment.

## Architecture

- ui/admin.py: server-side admin session and secret access

- app.py: entry point
- ai_client.py: APINex transport and validated structured interpretation
- vision.py: image normalization, vision response validation and Tesseract fallback
- ui/workspace.py: input, state and rendering
- ui/graph.py: interactive Pyvis graph and evidence inspector
- ui/progress.py: native live research status and worker-to-UI activity timeline
- ui/timeline.py: interactive cumulative publication activity chart, source distribution and links (relative provider dates marked approximate)
- ui/graph_panel.html: graph controls, evidence inspector and source navigation
- ui/styles.css and ui/assets: presentation assets
- investigation.py: intake, privacy boundaries, targeted queries, optional screenshot transcription, optional domain reputation and assessment
- sources.py: public search and evidence extraction
- knowledge.py: RDF representation and SPARQL forward-chaining rules
- test_knowledge.py: repeatable checks for inference and evidence withdrawal

RDF assertions include source provenance and exact matching excerpts. Eleven SPARQL CONSTRUCT rules compute a finite positive-rule closure. R1–R4 infer pattern overlap, shared reviewed indicators, possible associations and review requirements. R5–R11 derive warning combinations, public pattern and domain mentions, scanner reputation signals and precaution recommendations. No numeric scam probability, culprit attribution or full OWL inference is claimed. Source independence and domain specificity remain human-reviewed.

A reported tactic or matching mention does not prove fraud. VirusTotal vendor detections are a reputation signal, not a probability. Lack of matches does not mean a website is safe.

## Deployment

Streamlit Community Cloud, main branch, app.py, Python 3.12. All visitors can use the configured external providers, image analysis, research and reasoning without signing in. Only administrators can view, test and change API settings. Provider keys remain server-side; temporary administrator overrides apply to all users until process restart. Persist changes by updating Cloud Secrets. Public investigations have a short per-session cooldown and a shared three-investigation concurrency limit; these are basic resource controls, not a hard quota or abuse-prevention guarantee. Set provider budget limits as appropriate. Configure server-side secrets in Streamlit Community Cloud > app settings > Secrets (or .streamlit/secrets.toml locally). Never commit that file.

~~~toml
ADMIN_PASSWORD = "replace-with-a-long-unique-random-password-at-least-16-characters"
APINEX_API_KEY = "replace-with-key"
APINEX_MODEL = "free/gemini-4-hydrogen"
FIRECRAWL_API_KEY = "replace-with-key"
VIRUSTOTAL_API_KEY = "replace-with-key"
APINEX_API_KEY_2 = "replace-with-second-key"
APINEX_MODEL_2 = "free/glm-5.3-flash"
~~~

Admin sessions expire after one hour. Sign out clears the current session. Public research remains available. Login attempts are throttled within the running application process. This lightweight single-admin gate is suitable for the university deployment, not a substitute for production identity management.

References: [RDFLib](https://github.com/RDFLib/rdflib), [Pyvis](https://github.com/WestHealth/pyvis), [Firecrawl](https://docs.firecrawl.dev/features/search), [APINex](https://apinex.bond/developers/models/chat), [VirusTotal](https://docs.virustotal.com/reference/domain-info).

## Release checks

Run `python test_knowledge.py` and `python test_ai_client.py` before changing models or inference rules. For a no-key walkthrough use Example case: remove one report, inspect the resulting graph, compare the inferred facts and export the Turtle file. For a live walkthrough submit a redacted suspicious message or screenshot, inspect the source excerpts, and open Activity analytics. A sparse publication timeline is not a measurement of the frequency of actual fraud. A zero-detection VirusTotal result is not proof of safety. Public API usage is concurrency-limited and session-throttled but not a hard quota or abuse-prevention guarantee. Runtime API settings are process-local; persist settings in Streamlit Secrets.
