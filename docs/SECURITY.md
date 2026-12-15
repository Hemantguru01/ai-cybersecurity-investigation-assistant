# Security architecture and known limitations

This is a local, single-user analysis tool. It is **not hardened for a shared or internet-facing deployment.**

## Trust boundaries

| Input | Trust | Handling |
|---|---|---|
| Uploaded logs | untrusted | parsed as data, never executed |
| Retrieved documents | untrusted | scanned, delimited, cited |
| Claude's output | untrusted | schema-checked, then checked against stored evidence |
| Configuration and `.env` | trusted | read locally, `.env` is git-ignored |

## Controls

- **Uploads:** file type allow-list, 20 MB and 200,000 record limits, sanitised file names, and rejected
  rows recorded with a reason.
- **Prompt injection:** log fields and documents go to the model as delimited JSON data with delimiter
  look-alikes neutralised. Passages with instruction-like text are withheld and listed. The model has no tools.
- **Evidence validation:** unknown event, alert, citation and technique IDs are removed, as are IP
  addresses and timestamps absent from the evidence. Claims of confirmed compromise are reworded.
  Steps containing commands or offensive actions are removed. Every correction is logged.
- **Human control:** review is always required, containment steps always say approval is needed, and the
  application has no code that blocks, disables or changes anything.
- **Output rendering:** log text is escaped in Markdown, HTML and dashboard views. HTML reports have no
  scripts and a restrictive content security policy.
- **Local only:** the documented commands bind the API and the dashboard to 127.0.0.1. `.streamlit/config.toml` also
  sets this for the dashboard when it is started from the project folder.
- **Other websites:** the API refuses requests for host names outside `CIA_ALLOWED_HOSTS` and requests whose `Origin` is
  another site, so a web page open in the user's browser cannot use the local API.
- **Hostile input:** JSON nested more than 32 levels deep, invalid Unicode and out-of-range numbers are rejected.
- **API:** setting `CIA_API_KEY` requires an `X-API-Key` header on everything
  except `/health`, compared in constant time.
- **Secrets:** read from the environment only, held as `SecretStr`, never logged.
- **Database:** parameterised SQL.

## Known limitations

- No user accounts, roles, TLS or rate limiting. The API key is off by default and is a
  single shared secret, so the analyst name on a review is whatever was typed.
- The database and reports are not encrypted. Protect the folder if you load real logs.
- With `CIA_LLM_PROVIDER=anthropic`, incident evidence (accounts, addresses, hosts, event text) is **sent to
  Anthropic's API**. Get approval before using real logs. The default `offline` sends nothing.
- Injection detection is a list of English patterns and can be evaded. The model having no tools, and the
  evidence validator, are the stronger controls.
- The validator checks references, not reasoning. In testing it caught 156 of 156 invented or unsafe references, but
  none of 48 wrong statements, such as a false count or an unrelated technique tied to a real event.
- The injection filter flagged 12 of 12 known phrasings and 0 of 12 rewordings, translations or encodings.
  See `evaluation/results/robustness_evaluation.json`.
- The embedding model is downloaded from Hugging Face without a pinned revision.
- `models/**/*.joblib` is a pickle format, which can run code when loaded. Only load models you trained.
- Dependency versions are ranges, not hashes.

## Checks performed

See [REPOSITORY_AUDIT.md](REPOSITORY_AUDIT.md). One issue was found and fixed in this audit: a crafted username
such as `![x](http://host/p.png)` was rendered as a remote image in Markdown reports and the dashboard.
No independent penetration test has been done.
