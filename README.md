# Cloudflare Gateway Pi-hole Scripts (CGPS) — Security-First Edition

![Cloudflare Gateway Analytics screenshot showing a thousand blocked DNS requests](.github/images/gateway_analytics.png)

Cloudflare Gateway allows you to create custom firewall policies to filter **DNS, L4 (Network/SNI/IP), and HTTP** traffic. CGPS automates downloading, deduplicating, and syncing threat intelligence feeds, ad/tracker/gambling blocklists, and native Cloudflare security policies directly into your Cloudflare Zero Trust account — even on the **Free Plan** (up to 300 lists / 300,000 items).

## About the individual scripts

- `config/security.js` — Modular configuration for threat categories, list prefixes, block page reasons, Cloudflare security category IDs, dangerous file extensions, and default feed URLs.
- `download_lists.js` — Downloads allowlists and categorized blocklists (`security_blocklist.txt`, `security_ip_blocklist.txt`, `general_blocklist.txt`) without overwriting your local `custom_allowlist.txt`.
- `cf_list_create.js` — Normalizes, deduplicates, and syncs categorized Zero Trust Lists (`CGPS Security`, `CGPS Security IP`, `CGPS General`) using dynamic **Security-First** quota allocation.
- `cf_gateway_rule_create.js` — Creates or updates multi-layer Cloudflare Gateway rules (DNS, HTTP, and L4) with threat-specific custom block pages based on your `.env` toggles.
- `cf_defragment.js` — Defragments chunked lists across all CGPS categories, updates affected rules, and deletes empty lists.
- `cf_list_delete.js` — Deletes all CGPS Zero Trust Lists (both new categorized lists and legacy `CGPS List - Chunk *` lists) when `CGPS_DELETION_ENABLED=true`.
- `cf_gateway_rule_delete.js` — Deletes all CGPS Gateway Rules (both new `CGPS - *` rules and legacy `CGPS Filter Lists*` rules) when `CGPS_DELETION_ENABLED=true`.

## Features

- **Security-First Dynamic Quota (300 Lists / 300,000 Items):** Malware, Ransomware, C2, and Phishing feeds are always processed first so critical security domains are never truncated by the Free Plan limit. Remaining list capacity is automatically allocated to Ads, Trackers & Gambling lists.
- **Multi-Layer Protection (DNS + L4 + HTTP):**
  - Native Cloudflare Security Categories at both **DNS** and **HTTP** layers (Malware, Command & Control/Botnet, Ransomware, Phishing, Spyware, Cryptomining, DGA, DNS Tunneling, Brand Embedding).
  - Custom Threat Intelligence Domain Lists (HaGeZi TIF Medium, Abuse.ch URLhaus, ThreatFox, Phishing Army).
  - Opt-in **L4 Botnet & C2 IP Blocking** (`type: "IP"` lists using Abuse.ch Feodo Tracker & SSLBL).
  - Opt-in **HTTP Dangerous File Download Blocking** (`.scr`, `.vbs`, `.hta`, `.ps1`, `.bat`, `.iso`, `.exe`, `.msi`, `.dll`, `.jar`, etc.).
  - Opt-in **L4 SNI Filtering** for Security and General lists.
- **Threat-Specific Custom Block Pages:** Each DNS/HTTP rule displays a clear `block_reason` explaining why a request was blocked.
- **Persistent Local Allowlist (`custom_allowlist.txt`):** Never overwritten by `download_lists.js`; add false-positive domains here anytime.
- **Smart List Sync & Defragmentation:** Supports hosts files, Adblock syntax, domain lists, and IPv4/CIDR lists; strips comments, duplicates, private IPs, and redundant subdomains.
- **Monitoring:** Optional Discord-compatible webhook notifications with per-category summaries.

## Usage

### Prerequisites

1. **Node.js v24+** installed on your machine.
2. **Cloudflare [Zero Trust](https://one.dash.cloudflare.com/) account** — the Free Plan (up to 300 lists / 300,000 items) is sufficient.
3. **Cloudflare API Token** with Zero Trust read and edit permissions, plus your **Account ID**. See [extended_guide.md](extended_guide.md#cloudflare_api_token) for instructions.
4. *(Recommended for full L4 + HTTP protection)* **Cloudflare WARP client** enrolled in Zero Trust with **TLS Decryption** enabled in Gateway settings.
5. *(Optional)* A Discord (or compatible) webhook URL for update notifications.

### Step-by-Step Local Setup

1. **Clone the repository and install dependencies:**
   ```bash
   git clone <your-repo-url>
   cd cloudflare-gateway-pihole-scripts
   npm install
   ```

2. **Create your `.env` file from the template:**
   ```bash
   cp .env.example .env
   ```
   Fill in `CLOUDFLARE_API_TOKEN` and `CLOUDFLARE_ACCOUNT_ID`, then adjust the modular toggles as needed:

   | Variable | Default | Description |
   | --- | --- | --- |
   | `BLOCK_PAGE_ENABLED` | `1` | Shows custom Cloudflare block page with per-category `block_reason`. |
   | `ENABLE_DNS_SECURITY_CATEGORIES` | `1` | Blocks Cloudflare native security categories at DNS layer. |
   | `ENABLE_SECURITY_LISTS` | `1` | Priority 1: Syncs Malware/Ransomware/C2/Phishing domain lists (`CGPS Security`). |
   | `ENABLE_GENERAL_LISTS` | `1` | Priority 3: Uses remaining quota for Ads, Trackers & Gambling (`CGPS General`). |
   | `ENABLE_HTTP_SECURITY_CATEGORIES` | `1` | Blocks Cloudflare native security categories at HTTP layer (requires WARP + TLS decryption). |
   | `ENABLE_L4_IP_BLOCKLIST` | `0` | Opt-in Priority 2: Blocks Botnet & C2 IPs at L4 (`CGPS Security IP`, requires WARP). |
   | `ENABLE_HTTP_DANGEROUS_DOWNLOADS` | `0` | Opt-in: Blocks high-risk executable/script downloads at HTTP layer (requires WARP + TLS decryption). |
   | `BLOCK_BASED_ON_SNI` | `0` | Opt-in: Enables L4 SNI-based filtering (requires WARP). |
   | `SECURITY_CATEGORY_IDS` | `80,83,117,131,153,175,176,178` | Optional override for Cloudflare Security Category IDs. |
   | `DANGEROUS_FILE_EXTENSIONS` | `scr,vbs,vbe,hta,ps1,bat,cmd,pif,com,iso,img,msi,exe,dll,jar` | Optional override for blocked HTTP download extensions. |

3. **(Optional) Add local allowlist exceptions:**
   Edit `custom_allowlist.txt` and add any trusted domains (one per line). This file is never overwritten when updating lists.

4. **Preview with a dry run (recommended first):**
   Downloads feeds and displays exact per-category quota allocation and active Gateway rules without modifying your Cloudflare account:
   ```bash
   npm run dry
   ```

5. **Migrating from an older CGPS setup (one-time step):**
   If your Cloudflare account already has legacy `CGPS List - Chunk *` lists or `CGPS Filter Lists` rules, remove them once so the full 300-list quota is available for the new categorized structure:
   ```bash
   CGPS_DELETION_ENABLED=true npm run cloudflare-delete
   ```

6. **Download feeds and apply lists + rules to Cloudflare Gateway:**
   ```bash
   npm run cloudflare-refresh
   ```
   *(Equivalent to `npm start`, or running `npm run download`, `npm run cloudflare-create:list`, and `npm run cloudflare-create:rule` individually.)*

7. **Ongoing maintenance:**
   - **Update lists & rules:** `npm run cloudflare-refresh`
   - **Download specific category only:** `npm run download:security`, `npm run download:security-ip`, `npm run download:general`, or `npm run download:allowlist`
   - **Defragment lists & remove empty chunks:** `npm run cloudflare-defragment`
   - **Remove all CGPS rules & lists:** `CGPS_DELETION_ENABLED=true npm run cloudflare-delete`

### Running in GitHub Actions (Recommended $0 Auto-Update)

A ready-to-use workflow is included at `.github/workflows/update-cloudflare-gateway.yml` (also mirrored in `auto_update_github_action.yml`):

- **Weekly refresh:** Runs automatically every **Sunday at 03:00 WIB** (`Saturday 20:00 UTC`).
- **Weekly defragment:** Runs automatically every **Sunday at 04:00 WIB** (`Saturday 21:00 UTC`).
- **Manual run (`workflow_dispatch`):** Trigger anytime from the **Actions** tab and choose `refresh`, `dry-run`, or `defragment`.

Setup steps:
1. Push this repository to your own **private GitHub repository** (so your `config/security.js` and `custom_allowlist.txt` are used directly).
2. Add **Repository Secrets** (*Settings → Secrets and variables → Actions → Secrets*):
   - `CLOUDFLARE_API_TOKEN` *(required)*
   - `CLOUDFLARE_ACCOUNT_ID` *(required)*
   - `CLOUDFLARE_LIST_ITEM_LIMIT` *(optional, defaults to `300000`)*
   - `DISCORD_WEBHOOK_URL` *(optional)*
   - `PING_URL` *(optional)*
3. Add **Repository Variables** (*Settings → Secrets and variables → Actions → Variables*, all optional):
   - `BLOCK_PAGE_ENABLED`, `ENABLE_DNS_SECURITY_CATEGORIES`, `ENABLE_SECURITY_LISTS`, `ENABLE_GENERAL_LISTS`, `ENABLE_HTTP_SECURITY_CATEGORIES`, `ENABLE_L4_IP_BLOCKLIST`, `ENABLE_HTTP_DANGEROUS_DOWNLOADS`, `BLOCK_BASED_ON_SNI`, `SECURITY_CATEGORY_IDS`, `DANGEROUS_FILE_EXTENSIONS`
   - `ALLOWLIST_URLS`, `SECURITY_BLOCKLIST_URLS`, `SECURITY_IP_BLOCKLIST_URLS`, `GENERAL_BLOCKLIST_URLS`
4. Open the **Actions** tab → **Update Cloudflare Gateway (Security-First)** → **Run workflow** (start with `dry-run` to verify, then `refresh`).

### Device Setup (DNS & WARP)

- **WARP + TLS Decryption (Recommended):** Install the Cloudflare WARP client on your devices, log in to your Zero Trust organization, and enable **TLS Decryption** in Zero Trust → Settings → Network. This enables DNS, L4 (IP/SNI), and HTTP protection + clean custom block pages.
- **DNS-only fallback:** Go to Zero Trust → Gateway → DNS Locations, copy your DoH/DoT or IPv4/IPv6 DNS addresses, and configure them on your router or device. (Set `ENABLE_HTTP_SECURITY_CATEGORIES=0`, `ENABLE_HTTP_DANGEROUS_DOWNLOADS=0`, `ENABLE_L4_IP_BLOCKLIST=0`, and `BLOCK_BASED_ON_SNI=0` if you do not use WARP.)

### Dry Runs

Set `DRY_RUN=1` (or run `npm run dry`) to test both `cf_list_create.js` and `cf_gateway_rule_create.js` safely. It prints the exact per-category domain/IP counts, chunk list usage, and which DNS/HTTP/L4 rules would be enabled or disabled without making any Cloudflare API calls.

<!-- markdownlint-disable-next-line MD026 -->
## Why not...

### Pi-hole or AdGuard Home?

- Complex setup to get it working outside your home
- Requires a dedicated server or Raspberry Pi

### NextDNS?

- DNS filtering is disabled after 300,000 queries per month on the free plan

### Cloudflare Gateway?

- Requires a valid payment card or PayPal account
- Limit of 300 lists / 300k items on the free plan

### A local hosts file?

- Potential performance issues, especially on [Windows](https://github.com/StevenBlack/hosts/issues/93)
- No automatic filter updates
- Doesn't work easily on mobile devices
- No analytics or L4/HTTP inspection

## License

MIT License. See `LICENSE` for more information.
