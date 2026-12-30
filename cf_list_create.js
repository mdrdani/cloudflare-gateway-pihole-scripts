import { existsSync } from "node:fs";
import { resolve } from "node:path";

import { BLOCK_REASONS, LIST_PREFIXES, RULE_NAMES } from "./config/security.js";
import {
  deleteZeroTrustListsOneByOne,
  getZeroTrustLists,
  getZeroTrustRules,
  matchesListPrefix,
  synchronizeZeroTrustLists,
  upsertZeroTrustDNSRule,
  upsertZeroTrustSNIRule,
} from "./lib/api.js";
import {
  DEBUG,
  DRY_RUN,
  ENABLE_GENERAL_LISTS,
  ENABLE_L4_IP_BLOCKLIST,
  ENABLE_SECURITY_LISTS,
  LIST_ITEM_LIMIT,
  LIST_ITEM_SIZE,
  PROCESSING_FILENAME,
} from "./lib/constants.js";
import { normalizeDomain, normalizeIP } from "./lib/helpers.js";
import {
  extractDomain,
  isComment,
  isValidDomain,
  isValidIPv4OrCIDR,
  memoize,
  notifyWebhook,
  readFile,
} from "./lib/utils.js";

const allowlistFilename = existsSync(PROCESSING_FILENAME.OLD_ALLOWLIST)
  ? PROCESSING_FILENAME.OLD_ALLOWLIST
  : PROCESSING_FILENAME.ALLOWLIST;
const customAllowlistFilename = PROCESSING_FILENAME.CUSTOM_ALLOWLIST;

const allowlist = new Map();
const memoizedNormalizeDomain = memoize(normalizeDomain);

const loadAllowlistFile = async (filename, required = false) => {
  if (!existsSync(filename)) {
    if (required) {
      console.error(
        `File not found: ${filename}. Please create an allowlist first, or run "npm run download" to download the recommended lists.`,
      );
      process.exit(1);
    }
    return 0;
  }

  let count = 0;
  console.log(`Processing allowlist: ${filename}`);
  await readFile(resolve(`./${filename}`), (line) => {
    const _line = line.trim();
    if (!_line || isComment(_line)) return;

    const domain = memoizedNormalizeDomain(_line, true);
    if (!isValidDomain(domain)) return;

    if (!allowlist.has(domain)) {
      allowlist.set(domain, 1);
      count++;
    }
  });
  return count;
};

const processDomainBlocklist = async ({
  label,
  filename,
  maxItems,
  sharedBlockedMap,
}) => {
  const stats = {
    label,
    processed: 0,
    duplicates: 0,
    unnecessary: 0,
    allowed: 0,
    domains: [],
    truncated: false,
  };

  if (maxItems <= 0) {
    console.warn(`[${label}] No remaining list quota available - Skipping.`);
    return stats;
  }

  if (!existsSync(filename)) {
    console.warn(
      `[${label}] File not found: ${filename}. Run "npm run download" first. Skipping.`,
    );
    return stats;
  }

  console.log(`Processing ${label}: ${filename} (cap: ${maxItems} domains)`);
  await readFile(resolve(`./${filename}`), (line, rl) => {
    if (stats.domains.length >= maxItems) {
      stats.truncated = true;
      return;
    }

    const _line = line.trim();
    if (!_line || isComment(_line)) return;

    const domain = memoizedNormalizeDomain(_line, false);
    if (!isValidDomain(domain)) return;

    stats.processed++;

    if (allowlist.has(domain)) {
      if (DEBUG) console.log(`[${label}] Found ${domain} in allowlist - Skipping`);
      stats.allowed++;
      return;
    }

    if (sharedBlockedMap.has(domain)) {
      if (DEBUG) console.log(`[${label}] Found ${domain} already blocked - Skipping`);
      stats.duplicates++;
      return;
    }

    for (const item of extractDomain(domain).slice(1)) {
      if (allowlist.has(item)) {
        if (DEBUG) {
          console.log(
            `[${label}] Found parent domain ${item} in allowlist - Skipping ${domain}`,
          );
        }
        stats.allowed++;
        return;
      }

      if (!sharedBlockedMap.has(item)) continue;

      if (DEBUG) {
        console.log(
          `[${label}] Found parent domain ${item} already blocked - Skipping ${domain}`,
        );
      }
      stats.unnecessary++;
      return;
    }

    sharedBlockedMap.set(domain, 1);
    stats.domains.push(domain);

    if (stats.domains.length >= maxItems) {
      stats.truncated = true;
      console.log(
        `[${label}] Quota cap (${maxItems} domains) reached - Stopping processing...`,
      );
      rl.close();
    }
  });

  return stats;
};

const processIPBlocklist = async ({ label, filename, maxItems }) => {
  const stats = {
    label,
    processed: 0,
    duplicates: 0,
    ips: [],
    truncated: false,
  };

  if (maxItems <= 0) {
    console.warn(`[${label}] No remaining list quota available - Skipping.`);
    return stats;
  }

  if (!existsSync(filename)) {
    console.warn(
      `[${label}] File not found: ${filename}. Run "npm run download:security-ip" first. Skipping.`,
    );
    return stats;
  }

  const seen = new Set();
  console.log(`Processing ${label}: ${filename} (cap: ${maxItems} IPs)`);
  await readFile(resolve(`./${filename}`), (line, rl) => {
    if (stats.ips.length >= maxItems) {
      stats.truncated = true;
      return;
    }

    const _line = line.trim();
    if (!_line || isComment(_line)) return;

    const ip = normalizeIP(_line);
    if (!isValidIPv4OrCIDR(ip)) return;

    stats.processed++;
    if (seen.has(ip)) {
      stats.duplicates++;
      return;
    }

    seen.add(ip);
    stats.ips.push(ip);

    if (stats.ips.length >= maxItems) {
      stats.truncated = true;
      console.log(
        `[${label}] Quota cap (${maxItems} IPs) reached - Stopping processing...`,
      );
      rl.close();
    }
  });

  return stats;
};

// 1. Load Allowlists (remote allowlist.txt + persistent local custom_allowlist.txt)
const baseAllowCount = await loadAllowlistFile(allowlistFilename, false);
const customAllowCount = await loadAllowlistFile(customAllowlistFilename, false);
console.log(
  `Loaded ${allowlist.size} total allowlist domains (${baseAllowCount} base + ${customAllowCount} custom).\n`,
);

// Track quota in list chunks (each list holds up to LIST_ITEM_SIZE items)
const accountListLimit = Math.floor(LIST_ITEM_LIMIT / LIST_ITEM_SIZE);
let existingLists = [];
let reservedExternalLists = 0;

if (!DRY_RUN) {
  const response = await getZeroTrustLists();
  existingLists = response.result || [];

  const activePrefixes = [
    ENABLE_SECURITY_LISTS ? LIST_PREFIXES.SECURITY_DOMAIN : null,
    ENABLE_L4_IP_BLOCKLIST ? LIST_PREFIXES.SECURITY_IP : null,
    ENABLE_GENERAL_LISTS ? LIST_PREFIXES.GENERAL_DOMAIN : null,
  ].filter(Boolean);

  const nonManagedLists = existingLists.filter(
    ({ name }) =>
      !activePrefixes.some((prefix) => matchesListPrefix(name, prefix)),
  );
  const legacyLists = nonManagedLists.filter(({ name }) =>
    matchesListPrefix(name, LIST_PREFIXES.LEGACY),
  );
  const otherListsCount = nonManagedLists.length - legacyLists.length;
  reservedExternalLists = nonManagedLists.length;

  const existingSecCount = existingLists.filter(({ name }) =>
    matchesListPrefix(name, LIST_PREFIXES.SECURITY_DOMAIN),
  ).length;
  const existingSecIpCount = existingLists.filter(({ name }) =>
    matchesListPrefix(name, LIST_PREFIXES.SECURITY_IP),
  ).length;
  const existingGenCount = existingLists.filter(({ name }) =>
    matchesListPrefix(name, LIST_PREFIXES.GENERAL_DOMAIN),
  ).length;

  console.log(
    `Cloudflare Zero Trust lists found: ${existingLists.length} / ${accountListLimit} ` +
      `(Security: ${existingSecCount}, Security IP: ${existingSecIpCount}, General: ${existingGenCount}, Legacy: ${legacyLists.length}, Other: ${otherListsCount})`,
  );

  if (reservedExternalLists > 0) {
    console.log(
      `Reserving ${reservedExternalLists} slot(s) for non-active/custom lists so total lists never exceed ${accountListLimit}.`,
    );
    if (legacyLists.length > 0) {
      console.warn(
        `Tip: Run "CGPS_DELETION_ENABLED=true npm run cloudflare-delete" once to reclaim ${legacyLists.length} legacy list slot(s).`,
      );
    }
  }
}

const maxTotalLists = Math.max(0, accountListLimit - reservedExternalLists);
const existingSecurityDomainCount = existingLists.filter(({ name }) =>
  matchesListPrefix(name, LIST_PREFIXES.SECURITY_DOMAIN),
).length;
const existingSecurityIpCount = existingLists.filter(({ name }) =>
  matchesListPrefix(name, LIST_PREFIXES.SECURITY_IP),
).length;
let remainingLists = maxTotalLists;

// Shared blocked domain map prevents duplicating Security domains inside General lists
const sharedBlockedDomains = new Map();

// 2. Priority 1: Security Domain Lists (Malware, Ransomware, C2, Phishing)
let securityDomainStats = {
  label: "Security Domains",
  processed: 0,
  duplicates: 0,
  unnecessary: 0,
  allowed: 0,
  domains: [],
  truncated: false,
};
if (ENABLE_SECURITY_LISTS) {
  securityDomainStats = await processDomainBlocklist({
    label: "Security Domains",
    filename: PROCESSING_FILENAME.SECURITY_BLOCKLIST,
    maxItems: remainingLists * LIST_ITEM_SIZE,
    sharedBlockedMap: sharedBlockedDomains,
  });
  const neededSecurityLists = Math.ceil(
    securityDomainStats.domains.length / LIST_ITEM_SIZE,
  );
  // Account for existing Cloudflare chunks that stay allocated until defragment runs
  remainingLists = Math.max(
    0,
    remainingLists - Math.max(existingSecurityDomainCount, neededSecurityLists),
  );
}

// 3. Priority 2 (Opt-in): Security L4 C2 IP Lists
let securityIpStats = {
  label: "Security C2 IPs",
  processed: 0,
  duplicates: 0,
  ips: [],
  truncated: false,
};
if (ENABLE_L4_IP_BLOCKLIST) {
  securityIpStats = await processIPBlocklist({
    label: "Security C2 IPs",
    filename: PROCESSING_FILENAME.SECURITY_IP_BLOCKLIST,
    maxItems: remainingLists * LIST_ITEM_SIZE,
  });
  const neededSecurityIpLists = Math.ceil(
    securityIpStats.ips.length / LIST_ITEM_SIZE,
  );
  remainingLists = Math.max(
    0,
    remainingLists - Math.max(existingSecurityIpCount, neededSecurityIpLists),
  );
}

// 4. Priority 3 (Optional): General Ads, Trackers & Gambling Lists (gets 100% remaining quota)
let generalDomainStats = {
  label: "General (Ads & Gambling)",
  processed: 0,
  duplicates: 0,
  unnecessary: 0,
  allowed: 0,
  domains: [],
  truncated: false,
};
if (ENABLE_GENERAL_LISTS) {
  const generalFilename = existsSync(PROCESSING_FILENAME.GENERAL_BLOCKLIST)
    ? PROCESSING_FILENAME.GENERAL_BLOCKLIST
    : existsSync(PROCESSING_FILENAME.OLD_BLOCKLIST)
      ? PROCESSING_FILENAME.OLD_BLOCKLIST
      : PROCESSING_FILENAME.BLOCKLIST;

  generalDomainStats = await processDomainBlocklist({
    label: "General (Ads & Gambling)",
    filename: generalFilename,
    maxItems: remainingLists * LIST_ITEM_SIZE,
    sharedBlockedMap: sharedBlockedDomains,
  });
  remainingLists -= Math.ceil(generalDomainStats.domains.length / LIST_ITEM_SIZE);
}

const securityDomainListCount = Math.ceil(
  securityDomainStats.domains.length / LIST_ITEM_SIZE,
);
const securityIpListCount = Math.ceil(
  securityIpStats.ips.length / LIST_ITEM_SIZE,
);
const generalDomainListCount = Math.ceil(
  generalDomainStats.domains.length / LIST_ITEM_SIZE,
);
const totalListsUsed =
  securityDomainListCount + securityIpListCount + generalDomainListCount;

console.log("\n================ CGPS Quota Summary ================");
console.log(
  `[Security Domains] ${securityDomainStats.domains.length} domains -> ${securityDomainListCount} list(s) ` +
    `(processed: ${securityDomainStats.processed}, dup: ${securityDomainStats.duplicates}, ` +
    `unnecessary: ${securityDomainStats.unnecessary}, allowed: ${securityDomainStats.allowed})`,
);
if (ENABLE_L4_IP_BLOCKLIST) {
  console.log(
    `[Security C2 IPs]  ${securityIpStats.ips.length} IPs -> ${securityIpListCount} list(s) ` +
      `(processed: ${securityIpStats.processed}, dup: ${securityIpStats.duplicates})`,
  );
}
if (ENABLE_GENERAL_LISTS) {
  console.log(
    `[General Ads/Judi] ${generalDomainStats.domains.length} domains -> ${generalDomainListCount} list(s) ` +
      `(processed: ${generalDomainStats.processed}, dup: ${generalDomainStats.duplicates}, ` +
      `unnecessary: ${generalDomainStats.unnecessary}, allowed: ${generalDomainStats.allowed}` +
      `${generalDomainStats.truncated ? ", capped at remaining quota" : ""})`,
  );
}
console.log(
  `Total Zero Trust lists used: ${totalListsUsed} / ${maxTotalLists} (${remainingLists} list(s) spare)`,
);
console.log("====================================================\n");

(async () => {
  if (DRY_RUN) {
    console.log(
      "Dry run complete - no lists were created or modified. Remove DRY_RUN=1 to apply changes.",
    );
    return;
  }

  // Auto-reclaim slots from CGPS General if Security lists grew and total account lists would exceed accountListLimit
  const neededNewSecurityDomainLists = ENABLE_SECURITY_LISTS
    ? Math.max(0, securityDomainListCount - existingSecurityDomainCount)
    : 0;
  const neededNewSecurityIpLists = ENABLE_L4_IP_BLOCKLIST
    ? Math.max(0, securityIpListCount - existingSecurityIpCount)
    : 0;
  const neededNewSecuritySlots =
    neededNewSecurityDomainLists + neededNewSecurityIpLists;
  const currentFreeSlots = Math.max(0, accountListLimit - existingLists.length);
  const shortfall = neededNewSecuritySlots - currentFreeSlots;

  if (shortfall > 0) {
    const generalChunkPrefix = `${LIST_PREFIXES.GENERAL_DOMAIN} - Chunk `;
    const existingGeneralLists = existingLists
      .filter(({ name }) => matchesListPrefix(name, LIST_PREFIXES.GENERAL_DOMAIN))
      .sort((a, b) => {
        const aNum = parseInt(a.name.replace(generalChunkPrefix, ""), 10) || 0;
        const bNum = parseInt(b.name.replace(generalChunkPrefix, ""), 10) || 0;
        return bNum - aNum;
      });

    const reclaimCount = Math.min(shortfall, existingGeneralLists.length);
    if (reclaimCount > 0) {
      const listsToReclaim = existingGeneralLists.slice(0, reclaimCount);
      const reclaimIds = new Set(listsToReclaim.map((l) => l.id));
      const listsAfterReclaim = existingLists.filter(
        (l) => !reclaimIds.has(l.id),
      );

      console.log(
        `Security lists need ${neededNewSecuritySlots} new slot(s) (${currentFreeSlots} free). ` +
          `Auto-reclaiming ${reclaimCount} chunk(s) from "${LIST_PREFIXES.GENERAL_DOMAIN}"...`,
      );

      // Detach reclaimed lists from General Gateway rules before deleting them
      const { result: existingRules = [] } = await getZeroTrustRules();
      if (existingRules.some((r) => r.name === RULE_NAMES.DNS_GENERAL_LISTS)) {
        await upsertZeroTrustDNSRule(
          listsAfterReclaim,
          RULE_NAMES.DNS_GENERAL_LISTS,
          {
            prefix: LIST_PREFIXES.GENERAL_DOMAIN,
            blockReason: BLOCK_REASONS.DNS_GENERAL_LISTS,
            existingRules,
          },
        );
      }
      if (existingRules.some((r) => r.name === RULE_NAMES.L4_SNI_GENERAL)) {
        await upsertZeroTrustSNIRule(
          listsAfterReclaim,
          RULE_NAMES.L4_SNI_GENERAL,
          {
            prefix: LIST_PREFIXES.GENERAL_DOMAIN,
            blockReason: BLOCK_REASONS.L4_SNI_GENERAL,
            existingRules,
          },
        );
      }

      await deleteZeroTrustListsOneByOne(listsToReclaim);
      existingLists = listsAfterReclaim;
    }
  }

  if (ENABLE_SECURITY_LISTS) {
    await synchronizeZeroTrustLists(securityDomainStats.domains, {
      prefix: LIST_PREFIXES.SECURITY_DOMAIN,
      type: "DOMAIN",
      existingLists,
    });
  }

  if (ENABLE_L4_IP_BLOCKLIST) {
    await synchronizeZeroTrustLists(securityIpStats.ips, {
      prefix: LIST_PREFIXES.SECURITY_IP,
      type: "IP",
      existingLists,
    });
  }

  if (ENABLE_GENERAL_LISTS) {
    await synchronizeZeroTrustLists(generalDomainStats.domains, {
      prefix: LIST_PREFIXES.GENERAL_DOMAIN,
      type: "DOMAIN",
      existingLists,
    });
  }

  const summaryParts = [
    ENABLE_SECURITY_LISTS
      ? `Security: ${securityDomainStats.domains.length} domains (${securityDomainListCount} lists)`
      : null,
    ENABLE_L4_IP_BLOCKLIST
      ? `C2 IPs: ${securityIpStats.ips.length} IPs (${securityIpListCount} lists)`
      : null,
    ENABLE_GENERAL_LISTS
      ? `General: ${generalDomainStats.domains.length} domains (${generalDomainListCount} lists)`
      : null,
  ].filter(Boolean);

  await notifyWebhook(
    `CF List Create finished (${totalListsUsed}/${maxTotalLists} lists) — ${summaryParts.join(" | ")}`,
  );
})();
