# Cloudflare Configuration Review

A VS Code Copilot skill for authorized, read-only reviews of Cloudflare security configuration. It uses the bundled Python verifier and security checklists to produce CSV, JSON, or HTML reports. It does not change Cloudflare settings or remediate findings.

## Requirements

- VS Code Copilot with the `cloudflare-config-review` skill available.
- Python 3.10 or newer for the bundled verifier.
- A Cloudflare API token configured locally with the minimum read permissions needed for the products in scope. Missing permissions are reported as coverage gaps, not passes.

## Configure a Token

Create a dedicated, least-privilege, expiring read-only token in Cloudflare. Do not paste the token into Copilot Chat, a prompt, or a command.

The recommended credential file is outside the repository:

1. Create the directory `~/.config/cloudflare-config-review/`.
2. In VS Code, create or open `~/.config/cloudflare-config-review/.env`.
3. Enter the token locally in this format, replacing the placeholder with the token:

   ```dotenv
   CLOUDFLARE_API_TOKEN=<your-token>
   ```

4. Save the file and restrict its permissions to the owner. On macOS, run `chmod 600 ~/.config/cloudflare-config-review/.env` in a terminal.

Or else use this command below

export CLOUDFLARE_API_TOKEN=<your-token>

The skill also supports an explicitly selected credential file and a `CLOUDFLARE_API_TOKEN` process environment variable. The local file is usually more reliable because environment variables in a separate terminal may not be visible to VS Code. A workspace `.env` is a fallback; it is ignored by this repository, but an external credential file is preferable. Never commit credentials.

## Execute a Script for a  Single domain
Execute it for a single domain
python3 scripts/cloudflare_review.py --account-id 22e2b6974ca758a21c92d178d88d5d8d --zone "YOUR_COMPANY_ZONE_HERE" --probe-origin --format html --format csv --format json --output-dir reports_1/account-11f1b697

Replace `YOUR_COMPANY_ZONE_HERE` with your Cloudflare domain/zone to review.

## Execute a Script for a All domain
python3 scripts/cloudflare_review.py --account-id 22e2b6974ca758a21c92d178d88d5d8d --probe-origin --format html --format csv --format json --output-dir reports_1/account-22e2b697



## Use the Skill

In Copilot Chat, invoke the skill and specify the exact account scope and report format. Examples:

```text
/cloudflare-config-review account Production, HTML
/cloudflare-config-review account ID 0123456789abcdef0123456789abcdef, CSV and JSON
/cloudflare-config-review all accounts, HTML
```

Use exact account names or IDs. The skill does not default to all accounts; use `all accounts` only when that scope is authorized. You can provide multiple formats. If account scope or format is missing, the skill will ask for it. To use a non-default credential file, provide its path in the request, never the token value:

```text
/cloudflare-config-review account Production, JSON, credentials file /absolute/path/.env
```

The skill verifies authentication and account access before reviewing configuration. Reports are written to the active workspace's `output/` directory unless another output directory is specified. Review generated reports before sharing or committing them because they may contain account and configuration details.

## Review Boundaries

- API access is read-only and uses HTTPS GET requests.
- The skill does not deploy configuration, modify live settings, or apply remediation.
- Findings distinguish confirmed failures from review items and coverage gaps. Missing permissions or unavailable evidence are never treated as passes.
- The checklists are review prompts, not a certification standard or an exhaustive test suite. Product availability and scope depend on the Cloudflare account, plan, traffic paths, and threat model.
- The skill does not use Prowler.

## Repository Contents

- [`SKILL.md`](SKILL.md): Copilot skill instructions, review workflow, credential handling, and reporting requirements.
- [`scripts/cloudflare_review.py`](scripts/cloudflare_review.py): standard-library, read-only Cloudflare API verifier.
- [`references/checklists/README.md`](references/checklists/README.md): checklist overview and source references.
- [`references/checklists/DNS.md`](references/checklists/DNS.md): DNS records, DNSSEC, and related controls.
- [`references/checklists/CDN.md`](references/checklists/CDN.md): caching and CDN controls.
- [`references/checklists/Origin.md`](references/checklists/Origin.md): origin protection and exposure.
- [`references/checklists/WAF.md`](references/checklists/WAF.md): web application firewall controls.
- [`references/checklists/FW.md`](references/checklists/FW.md): network firewall controls.
- [`references/checklists/DDoS.md`](references/checklists/DDoS.md): DDoS protections and readiness.
- [`references/checklists/TLS.md`](references/checklists/TLS.md): TLS and certificate controls.
- [`references/checklists/Zero-Trust.md`](references/checklists/Zero-Trust.md): Access, Gateway, and Tunnel controls.
- [`references/checklists/Data-Protection.md`](references/checklists/Data-Protection.md): data protection controls.
- [`references/checklists/Observability.md`](references/checklists/Observability.md): logging, alerts, and monitoring controls.

## Offline Verifier Check

To run the verifier's offline sanity checks without credentials or network access:

```sh
python3 scripts/cloudflare_review.py --self-test
```
