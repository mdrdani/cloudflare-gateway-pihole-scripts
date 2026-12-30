/**
 * Modular security & filtering configuration for CGPS (Security-First Edition).
 *
 * Designed for Cloudflare Zero Trust Free Plan (max 300 lists / 300,000 items)
 * with WARP + TLS decryption enabled.
 */

export const LIST_PREFIXES = {
  SECURITY_DOMAIN: "CGPS Security",
  SECURITY_IP: "CGPS Security IP",
  GENERAL_DOMAIN: "CGPS General",
  // Legacy prefix kept so delete/cleanup scripts can cleanly remove old lists
  LEGACY: "CGPS List",
};

export const RULE_NAMES = {
  DNS_SECURITY_CATEGORIES: "CGPS - Security Categories (DNS)",
  DNS_SECURITY_LISTS: "CGPS - Security Threat Intel (DNS)",
  DNS_GENERAL_LISTS: "CGPS - Ads & Gambling (DNS)",
  HTTP_SECURITY_CATEGORIES: "CGPS - Security Categories (HTTP)",
  HTTP_DANGEROUS_DOWNLOADS: "CGPS - Dangerous File Downloads (HTTP)",
  L4_SECURITY_IP: "CGPS - Botnet & C2 IPs (L4)",
  L4_SNI_SECURITY: "CGPS - Security SNI Filtering (L4)",
  L4_SNI_GENERAL: "CGPS - General SNI Filtering (L4)",
  // Legacy prefix kept so delete scripts can cleanly remove old rules
  LEGACY_PREFIX: "CGPS Filter Lists",
};

export const BLOCK_REASONS = {
  DNS_SECURITY_CATEGORIES:
    "Blocked by CGPS: Malware, Ransomware, Phishing, or C2 Security Category.",
  DNS_SECURITY_LISTS:
    "Blocked by CGPS: Known Malware, Ransomware, Phishing, or C2 Threat Intelligence domain.",
  DNS_GENERAL_LISTS:
    "Blocked by CGPS: Ad, Tracker, or Gambling filter list. Add to custom_allowlist.txt if this was a mistake.",
  HTTP_SECURITY_CATEGORIES:
    "Blocked by CGPS (HTTP): Malicious website (Malware, Ransomware, Phishing, or C2).",
  HTTP_DANGEROUS_DOWNLOADS:
    "Blocked by CGPS (HTTP): High-risk executable or script file download blocked for ransomware/malware protection.",
  L4_SECURITY_IP:
    "Blocked by CGPS (L4): Known Botnet or Command & Control (C2) IP address.",
  L4_SNI_SECURITY:
    "Blocked by CGPS (SNI): Known Malware, Ransomware, or C2 domain.",
  L4_SNI_GENERAL:
    "Blocked by CGPS (SNI): Ad, Tracker, or Gambling filter list.",
};

/**
 * Default Cloudflare Gateway Security Category IDs.
 * Reference: GET /accounts/{account_id}/gateway/categories
 *  - 80:  Command and Control & Botnet
 *  - 83:  Cryptomining
 *  - 117: Malware
 *  - 131: Phishing
 *  - 153: Spyware
 *  - 175: DNS Tunneling
 *  - 176: DGA Domains
 *  - 178: Brand Embedding
 */
export const DEFAULT_SECURITY_CATEGORY_IDS = [
  80,
  83,
  117,
  131,
  153,
  175,
  176,
  178,
];

/**
 * Default high-risk file extensions blocked when ENABLE_HTTP_DANGEROUS_DOWNLOADS=1.
 */
export const DEFAULT_DANGEROUS_FILE_EXTENSIONS = [
  "scr",
  "vbs",
  "vbe",
  "hta",
  "ps1",
  "bat",
  "cmd",
  "pif",
  "com",
  "iso",
  "img",
  "msi",
  "exe",
  "dll",
  "jar",
];

/**
 * Recommended allowlist URLs (prevents false positives on banks, OS updates, etc.)
 */
export const RECOMMENDED_ALLOWLIST_URLS = [
  // Torrent trackers
  "https://raw.githubusercontent.com/sakib-m/Pi-hole-Torrent-Blocklist/refs/heads/main/all-torrent-trackers.txt",
  // Banks
  "https://raw.githubusercontent.com/AdguardTeam/HttpsExclusions/master/exclusions/banks.txt",
  // Official Discord domains
  "https://raw.githubusercontent.com/Dogino/Discord-Phishing-URLs/main/official-domains.txt",
  // macOS specific
  "https://raw.githubusercontent.com/AdguardTeam/HttpsExclusions/master/exclusions/mac.txt",
  // Windows specific
  "https://raw.githubusercontent.com/AdguardTeam/HttpsExclusions/master/exclusions/windows.txt",
  // URL shorteners
  "https://raw.githubusercontent.com/boutetnico/url-shorteners/master/list.txt",
  // Firefox sync, add-ons, etc.
  "https://raw.githubusercontent.com/AdguardTeam/HttpsExclusions/master/exclusions/firefox.txt",
  // Android apps
  "https://raw.githubusercontent.com/AdguardTeam/HttpsExclusions/master/exclusions/android.txt",
  // General allowlists
  "https://raw.githubusercontent.com/TogoFire-Home/AD-Settings/main/Filters/whitelist.txt",
  "https://raw.githubusercontent.com/DandelionSprout/AdGuard-Home-Whitelist/master/whitelist.txt",
  "https://raw.githubusercontent.com/AdguardTeam/AdGuardSDNSFilter/master/Filters/exclusions.txt",
  "https://raw.githubusercontent.com/AdguardTeam/HttpsExclusions/master/exclusions/issues.txt",
];

/**
 * Priority 1: Security Threat Intelligence Domain Feeds
 * Malware, Ransomware, C2, Phishing, Scam, Cryptojacking.
 * Processed FIRST so these domains are never truncated by the 300k Free Plan limit.
 */
export const RECOMMENDED_SECURITY_BLOCKLIST_URLS = [
  // HaGeZi Threat Intelligence Feeds (Mini - sized for 300k Free Plan so General Ads/Gambling still has room;
  // for Security-only mode you can override SECURITY_BLOCKLIST_URLS with adblock/tif.medium.txt)
  "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/adblock/tif.mini.txt",
  // URLhaus Malware Filter mirror (keyless)
  "https://malware-filter.gitlab.io/malware-filter/urlhaus-filter-domains.txt",
  // Phishing & scam domains
  "https://phishing.army/download/phishing_army_blocklist.txt",
];

/**
 * Priority 2 (Opt-in): Security Botnet & Ransomware C2 IP Feeds (L4)
 */
export const RECOMMENDED_SECURITY_IP_BLOCKLIST_URLS = [
  // Abuse.ch Feodo Tracker (Botnet / Ransomware C2 IPs)
  "https://feodotracker.abuse.ch/downloads/ipblocklist.txt",
  // Abuse.ch SSLBL Botnet C2 IP Blacklist
  "https://sslbl.abuse.ch/blacklist/sslipblacklist.txt",
];

/**
 * Priority 3 (Optional): General Ads, Trackers & Gambling/Judi Online Feeds
 * Automatically receives 100% of the remaining 300k item quota after Security lists.
 */
export const RECOMMENDED_GENERAL_BLOCKLIST_URLS = [
  // Balanced ads + tracker + malware (all-in-one)
  "https://small.oisd.nl/",
  // Ads & tracker (lightweight, low false positives)
  "https://raw.githubusercontent.com/StevenBlack/hosts/master/hosts",
  // Comprehensive adblock & trackers
  "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/adblock/pro.txt",
  // ========== GAMBLING / JUDI ONLINE ==========
  "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/adblock/gambling.txt",
  "https://raw.githubusercontent.com/StevenBlack/hosts/master/alternates/gambling/hosts",
  "https://raw.githubusercontent.com/Sinfonietta/hostfiles/master/gambling-hosts",
  "https://raw.githubusercontent.com/arfshl/anti-gambling-domains/main/domains.txt",
];
