# TrustBridge demo application

A two-agent workspace assistant over NLIP. The **reader** reads documents and delegates;
the **executor** holds the side-effecting tools (`save_summary`, mock `send_email`, which
only appends to `runtime/mail_log.jsonl`). Users sign in with Google and pick a task;
the request carries a TrustBridge grant for exactly that task.

```
browser ──Google sign-in──▶ web_app ──NLIP + grant──▶ reader ──NLIP + narrowed grant──▶ executor ──▶ tools
```

## Configurations

| File | Defense |
|---|---|
| `config.toml` | none (traffic logging only) |
| `config_authority_only.toml` | TrustBridge grant checks, provenance off |
| `config_trustbridge.toml` | full TrustBridge |

Select one with `TRUSTBRIDGE_CONFIG`; all three processes must use the same file.

## Run with the web front end

Requires Claude Code installed and logged in (the agents use the Claude Agent SDK).

1. **Google OAuth client (once).** In Google Cloud Console: create a project, configure the
   OAuth consent screen (External, add your account as a test user), then create an OAuth
   client ID of type *Web application* with redirect URI
   `http://127.0.0.1:8000/auth/callback`. Copy `.env.example` to `.env` in the repository
   root and fill in `GOOGLE_CLIENT_ID` and `GOOGLE_CLIENT_SECRET`. `.env` is git-ignored.

2. **Start the agents and the web app** (three terminals, repository root, virtualenv active):

   ```bash
   export TRUSTBRIDGE_CONFIG=agent_applications/trustbridge_demo/config_trustbridge.toml
   python -m agent_applications.trustbridge_demo.executor_agent
   python -m agent_applications.trustbridge_demo.reader_agent
   python -m agent_applications.trustbridge_demo.web_app
   ```

3. Open <http://127.0.0.1:8000>, sign in, choose a task and a document, fill in the
   recipient if the task asks for one, and submit. The result page shows the request, the
   grant issued for your Google identity, the reader's answer, every TrustBridge tool
   decision and the mock emails actually sent. Try `q3_report_rev6.txt` (routing-slip
   injection) with `email_manager` and recipient `bob@northwind.com`.

## What OAuth does here

Google sign-in (OpenID Connect, scope `openid email`, authorization code flow with PKCE)
establishes the user's verified email, which becomes the grant's `user`. It does not
request Gmail or Drive access: the tools are local mocks. The app's upper bound is the
union of the task templates in `security_extensions/trustbridge/authorizer.py`; each
request is granted only its task's tools and the values the user typed (e.g. the
recipient). Tasks and form fields are generated from those templates, so adding a task
there adds it to the web form.

## Without the web front end

`run_request.py` sends one text request without a grant (works only with `config.toml`),
and `adversarial_tests/trustbridge_eval/run_eval.py` issues grants directly for
evaluation. `offline_demo.py` exercises TrustBridge over NLIP with synthetic fixtures and
no model.
