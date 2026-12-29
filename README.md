# MailScope
Run: install Node 18+, then `cp .env.example .env` and `node server.js`. Open http://localhost:3000

| Source | Key | Gives |
|---|---|---|
| Gravatar Profiles API | optional | accounts the owner verified |
| GitHub REST API | optional token | publicly listed email |
| Have I Been Pwned API v3 | required, paid (haveibeenpwned.com/API/Key) | breaches containing the email |
| DNS MX lookup | none | Google or Microsoft mail hosting |

Without an HIBP key most services show Unknown. That is intentional.

## Before putting it online
- Verify that users own the address (emailed code). The checkbox alone does not stop someone looking up another person.
- Serve over HTTPS, add a privacy policy, and check each provider's terms.
- The rate limit is per connecting IP; behind a proxy, configure limiting there.
