# RedThread

Evidence-led scam investigation with an RDF knowledge graph and symbolic reasoning.

Live app: https://redthread.streamlit.app

## Run locally

Python 3.11 or 3.12:

~~~bash
python -m pip install -r requirements.txt
python test_knowledge.py
python -m streamlit run app.py
~~~

## Use RedThread

1. Choose Investigation. Describe an anonymized incident or supply a public website.
2. Optional: enter your own APINex key, upload up to three redacted screenshots, explicitly consent to transcription, and review the extracted text.
3. Optional: enable public research with Firecrawl (the query contains only generic scam topics and the explicitly supplied public domain). Reddit search is optional.
4. Optional: enable AI extraction or a read-only VirusTotal domain report with your own API keys.
5. Submit. Explore the graph, evidence, assessment and inferred relationships. Use evidence controls to remove reports or confirm independence. Export RDF/Turtle or inspect the rules.
6. Example case provides a no-key synthetic dataset.

Brand marks are loaded only for a fixed allowlist from Simple Icons CDN, with local SVG fallbacks. No arbitrary suspicious website logo URLs are fetched.

No keys are committed or required for local text analysis. Do not upload private or identifying details. Screenshots and text sent to APINex and its model provider leave the application; review and redact them before use. User inputs are held in Streamlit session state, not a project database. Public report snippets are unverified. Source links are displayed as text to avoid encouraging visits to suspicious sites.

## AI gateway

APINex uses the OpenAI-compatible https://api.apinex.bond/v1/chat/completions endpoint. Set the model ID to a vision-enabled Gemini model listed in your account. The default is gemini/3.8-flash; model access depends on your account. Use Test AI connection before submitting evidence. Screenshots require a vision-capable model. The optional AI interpretation receives only the current case, selected source excerpts, and rule results. It never inserts assertions or changes the assessment.

## Architecture

- app.py: entry point
- ai_client.py: APINex transport and bounded interpretation
- ui/workspace.py: input, state and rendering
- ui/graph.py: interactive Pyvis graph and evidence inspector
- ui/styles.css and ui/assets: presentation assets
- investigation.py: intake, privacy boundaries, targeted queries, optional screenshot transcription, optional domain reputation and assessment
- sources.py: public search and evidence extraction
- knowledge.py: RDF representation and SPARQL forward-chaining rules
- test_knowledge.py: repeatable checks for inference and evidence withdrawal

RDF assertions include source provenance and exact matching excerpts. Nine SPARQL CONSTRUCT rules compute a finite positive-rule closure. R1–R4 infer pattern overlap, shared reviewed indicators, possible associations and review requirements. R5–R9 derive warning combinations, public pattern and domain mentions, scanner reputation signals and precaution recommendations. No numeric scam probability, culprit attribution or full OWL inference is claimed. Source independence and domain specificity remain human-reviewed.

A reported tactic or matching mention does not prove fraud. VirusTotal vendor detections are a reputation signal, not a probability. Lack of matches does not mean a website is safe.

## Deployment

Streamlit Community Cloud, main branch, app.py, Python 3.12. API keys are entered by the tester and not shared through public server secrets. Do not add secrets to Git.

References: [RDFLib](https://github.com/RDFLib/rdflib), [Pyvis](https://github.com/WestHealth/pyvis), [Firecrawl](https://docs.firecrawl.dev/features/search), [APINex](https://apinex.bond/developers/models/chat), [VirusTotal](https://docs.virustotal.com/reference/domain-info).
