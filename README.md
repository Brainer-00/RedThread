# RedThread · Cyber threat intelligence

A small university KRR prototype that turns public scam-report excerpts into an evidence-linked RDF knowledge graph and uses declarative symbolic rules to infer possible associations. A connection is an investigation lead, not attribution or proof of fraud.

Follow the evidence. Find the connections.

## Start locally

Use Python 3.11 or 3.12. In this directory:

```bash
python -m venv .venv
# Windows PowerShell: .venv\Scripts\Activate.ps1
# macOS/Linux: source .venv/bin/activate
python -m pip install -r requirements.txt
python test_knowledge.py
python -m streamlit run app.py
```

The demo opens with no API keys. To use live collection, switch to **Live public search**. Firecrawl may accept a keyless request subject to its limits; use your own key if it does not. Enter a Gemini API key to enable AI extraction; the model field is configurable. Without an AI key, the app uses explicitly labeled local keyword extraction. **Paste reports** is another no-key option for anonymized text. Never enter confidential or personal details; public snippets passed to Gemini leave your application. No private social accounts, account profiling, or suspicious URL fetching are implemented.

## Deploy for free

1. Use the existing [RedThread repository](https://github.com/Brainer-00/RedThread), which includes the app, dependencies, theme and secret exclusions.
2. Open [Streamlit Community Cloud](https://share.streamlit.io/), sign in and connect GitHub.
3. Create app, choose your repository, branch `main`, entrypoint `app.py`. Choose Python 3.12 if prompted.
4. Deploy. Demo mode requires no secrets. For public hosting, let users provide their own optional keys; do not add shared API keys that visitors could consume. For a private test deployment, configure `FIRECRAWL_API_KEY`, `GEMINI_API_KEY`, and optionally `GEMINI_MODEL` in Streamlit's secrets or local environment. Do not commit API keys.

## Demonstration

- Open the fictional demo. Inspect the graph: report, tactic, domain and platform nodes have different colors.
- Inspect R01/R02. The two reports share a case-specific domain and tactic; their independence is pre-confirmed only in the fictional demo.
- Unselect the reviewed domain or independent pair. The stronger association disappears while the pattern similarity remains. Re-select to restore.
- Open **Logic rules** to show the four formal SPARQL CONSTRUCT rules. **Knowledge base** distinguishes asserted from inferred triples and supports Turtle export.
- Use live public search or paste anonymized reports. Live evidence needs human review before a stronger association can be inferred.

## KRR architecture

`Report` (id, title, evidence text, source, extracted facts) is the boundary model. `sources.py` collects and extracts candidate facts, with quotes required to match the original excerpt; semantic interpretation can still be wrong. `knowledge.py` is the sole owner of representation and inference. `app.py` owns session state and visualization. No database, account tracking or separate backend needed.

- **Representation:** RDF triples, RDFS class vocabulary, typed entities, evidence nodes and provenance links.
- **Reasoning:** variable-bound positive Horn-style rules expressed as SPARQL CONSTRUCT. Apply rules to a graph until a fixed point is reached. This is forward chaining over a finite RDF graph, not a trained model, full OWL reasoner or an answer-set solver.
- **R1** derives a shared pattern when two different reports have a matching tactic.
- **R2** derives a shared indicator when they mention the same human-reviewed domain.
- **R3** requires both derived predicates and human-confirmed independent sourcing.
- **R4** derives `needsReview` for the associated reports.
- **Evidence revision:** a changed input rebuilds the asserted graph and recomputes its closure, so unsupported inferred facts disappear. This is recomputation, not full non-monotonic logic.

Why SPARQL instead of Clingo + a graph database? One representation and query engine already provides the required inference mechanism; fewer dependencies and fewer mappings to maintain. Scope ceiling: at most eight public search results and manual corroboration. The prototype is not a production threat intelligence system.

### References

- [RDFLib](https://github.com/RDFLib/rdflib)
- [Pyvis](https://github.com/WestHealth/pyvis)
- [Streamlit](https://docs.streamlit.io/)
- [Firecrawl search](https://docs.firecrawl.dev/features/search)
- [Gemini API](https://ai.google.dev/gemini-api/docs)

The demonstration reports are synthetic. Live search returns snippets only, not verified full articles. Extracted mentions do not establish that a website is malicious. No personal identity, culprit, or guilt is inferred. Source independence and case specificity must be reviewed by a human. API access, quotas and model availability can change.
