import { BLOCK_REASONS, LIST_PREFIXES, RULE_NAMES } from "./config/security.js";
import {
  deleteZeroTrustRuleByName,
  getZeroTrustLists,
  getZeroTrustRules,
  upsertZeroTrustDangerousDownloadsRule,
  upsertZeroTrustDNSRule,
  upsertZeroTrustIPRule,
  upsertZeroTrustSecurityCategoriesRule,
  upsertZeroTrustSNIRule,
} from "./lib/api.js";
import {
  BLOCK_BASED_ON_SNI,
  DANGEROUS_FILE_EXTENSIONS,
  DRY_RUN,
  ENABLE_DNS_SECURITY_CATEGORIES,
  ENABLE_GENERAL_LISTS,
  ENABLE_HTTP_DANGEROUS_DOWNLOADS,
  ENABLE_HTTP_SECURITY_CATEGORIES,
  ENABLE_L4_IP_BLOCKLIST,
  ENABLE_SECURITY_LISTS,
  SECURITY_CATEGORY_IDS,
} from "./lib/constants.js";
import { notifyWebhook } from "./lib/utils.js";

if (DRY_RUN) {
  console.log("\n============ CGPS Gateway Rules (DRY RUN) ============");
  console.log(
    `[DNS]  ${RULE_NAMES.DNS_SECURITY_CATEGORIES}: ${ENABLE_DNS_SECURITY_CATEGORIES ? `ENABLED (${SECURITY_CATEGORY_IDS.length} categories)` : "DISABLED"}`,
  );
  console.log(
    `[DNS]  ${RULE_NAMES.DNS_SECURITY_LISTS}: ${ENABLE_SECURITY_LISTS ? `ENABLED (prefix: ${LIST_PREFIXES.SECURITY_DOMAIN})` : "DISABLED"}`,
  );
  console.log(
    `[DNS]  ${RULE_NAMES.DNS_GENERAL_LISTS}: ${ENABLE_GENERAL_LISTS ? `ENABLED (prefix: ${LIST_PREFIXES.GENERAL_DOMAIN})` : "DISABLED"}`,
  );
  console.log(
    `[HTTP] ${RULE_NAMES.HTTP_SECURITY_CATEGORIES}: ${ENABLE_HTTP_SECURITY_CATEGORIES ? `ENABLED (${SECURITY_CATEGORY_IDS.length} categories)` : "DISABLED"}`,
  );
  console.log(
    `[HTTP] ${RULE_NAMES.HTTP_DANGEROUS_DOWNLOADS}: ${ENABLE_HTTP_DANGEROUS_DOWNLOADS ? `ENABLED (${DANGEROUS_FILE_EXTENSIONS.join(", ")})` : "DISABLED"}`,
  );
  console.log(
    `[L4]   ${RULE_NAMES.L4_SECURITY_IP}: ${ENABLE_L4_IP_BLOCKLIST ? `ENABLED (prefix: ${LIST_PREFIXES.SECURITY_IP})` : "DISABLED"}`,
  );
  console.log(
    `[L4]   ${RULE_NAMES.L4_SNI_SECURITY} / ${RULE_NAMES.L4_SNI_GENERAL}: ${BLOCK_BASED_ON_SNI ? "ENABLED" : "DISABLED"}`,
  );
  console.log("======================================================\n");
  console.log("Dry run complete - no Gateway rules were created or modified.");
  process.exit(0);
}

const [{ result: lists = [] }, { result: existingRules = [] }] =
  await Promise.all([getZeroTrustLists(), getZeroTrustRules()]);

const activeRules = [];

// 1. DNS Native Security Categories (Malware, Ransomware, C2, Phishing, DGA, DNS Tunneling)
if (ENABLE_DNS_SECURITY_CATEGORIES) {
  const created = await upsertZeroTrustSecurityCategoriesRule(
    SECURITY_CATEGORY_IDS,
    RULE_NAMES.DNS_SECURITY_CATEGORIES,
    "dns",
    {
      blockReason: BLOCK_REASONS.DNS_SECURITY_CATEGORIES,
      existingRules,
    },
  );
  if (created) activeRules.push(RULE_NAMES.DNS_SECURITY_CATEGORIES);
} else {
  await deleteZeroTrustRuleByName(RULE_NAMES.DNS_SECURITY_CATEGORIES, existingRules);
}

// 2. DNS Security Threat Intel Lists (CGPS Security - Chunk *)
if (ENABLE_SECURITY_LISTS) {
  const created = await upsertZeroTrustDNSRule(
    lists,
    RULE_NAMES.DNS_SECURITY_LISTS,
    {
      prefix: LIST_PREFIXES.SECURITY_DOMAIN,
      blockReason: BLOCK_REASONS.DNS_SECURITY_LISTS,
      existingRules,
    },
  );
  if (created) activeRules.push(RULE_NAMES.DNS_SECURITY_LISTS);
} else {
  await deleteZeroTrustRuleByName(RULE_NAMES.DNS_SECURITY_LISTS, existingRules);
}

// 3. DNS General Ads & Gambling Lists (CGPS General - Chunk *)
if (ENABLE_GENERAL_LISTS) {
  const created = await upsertZeroTrustDNSRule(
    lists,
    RULE_NAMES.DNS_GENERAL_LISTS,
    {
      prefix: LIST_PREFIXES.GENERAL_DOMAIN,
      blockReason: BLOCK_REASONS.DNS_GENERAL_LISTS,
      existingRules,
    },
  );
  if (created) activeRules.push(RULE_NAMES.DNS_GENERAL_LISTS);
} else {
  await deleteZeroTrustRuleByName(RULE_NAMES.DNS_GENERAL_LISTS, existingRules);
}

// 4. HTTP Native Security Categories (requires WARP + TLS decryption)
if (ENABLE_HTTP_SECURITY_CATEGORIES) {
  const created = await upsertZeroTrustSecurityCategoriesRule(
    SECURITY_CATEGORY_IDS,
    RULE_NAMES.HTTP_SECURITY_CATEGORIES,
    "http",
    {
      blockReason: BLOCK_REASONS.HTTP_SECURITY_CATEGORIES,
      existingRules,
    },
  );
  if (created) activeRules.push(RULE_NAMES.HTTP_SECURITY_CATEGORIES);
} else {
  await deleteZeroTrustRuleByName(RULE_NAMES.HTTP_SECURITY_CATEGORIES, existingRules);
}

// 5. HTTP Dangerous File Downloads (opt-in, requires WARP + TLS decryption)
if (ENABLE_HTTP_DANGEROUS_DOWNLOADS) {
  const created = await upsertZeroTrustDangerousDownloadsRule(
    DANGEROUS_FILE_EXTENSIONS,
    RULE_NAMES.HTTP_DANGEROUS_DOWNLOADS,
    {
      blockReason: BLOCK_REASONS.HTTP_DANGEROUS_DOWNLOADS,
      existingRules,
    },
  );
  if (created) activeRules.push(RULE_NAMES.HTTP_DANGEROUS_DOWNLOADS);
} else {
  await deleteZeroTrustRuleByName(RULE_NAMES.HTTP_DANGEROUS_DOWNLOADS, existingRules);
}

// 6. L4 Botnet & C2 IP Blocklist (opt-in, requires WARP)
if (ENABLE_L4_IP_BLOCKLIST) {
  const created = await upsertZeroTrustIPRule(lists, RULE_NAMES.L4_SECURITY_IP, {
    prefix: LIST_PREFIXES.SECURITY_IP,
    blockReason: BLOCK_REASONS.L4_SECURITY_IP,
    existingRules,
  });
  if (created) activeRules.push(RULE_NAMES.L4_SECURITY_IP);
} else {
  await deleteZeroTrustRuleByName(RULE_NAMES.L4_SECURITY_IP, existingRules);
}

// 7. L4 SNI Filtering (opt-in, requires WARP)
if (BLOCK_BASED_ON_SNI && ENABLE_SECURITY_LISTS) {
  const created = await upsertZeroTrustSNIRule(
    lists,
    RULE_NAMES.L4_SNI_SECURITY,
    {
      prefix: LIST_PREFIXES.SECURITY_DOMAIN,
      blockReason: BLOCK_REASONS.L4_SNI_SECURITY,
      existingRules,
    },
  );
  if (created) activeRules.push(RULE_NAMES.L4_SNI_SECURITY);
} else {
  await deleteZeroTrustRuleByName(RULE_NAMES.L4_SNI_SECURITY, existingRules);
}

if (BLOCK_BASED_ON_SNI && ENABLE_GENERAL_LISTS) {
  const created = await upsertZeroTrustSNIRule(lists, RULE_NAMES.L4_SNI_GENERAL, {
    prefix: LIST_PREFIXES.GENERAL_DOMAIN,
    blockReason: BLOCK_REASONS.L4_SNI_GENERAL,
    existingRules,
  });
  if (created) activeRules.push(RULE_NAMES.L4_SNI_GENERAL);
} else {
  await deleteZeroTrustRuleByName(RULE_NAMES.L4_SNI_GENERAL, existingRules);
}

console.log(`\nActive CGPS Gateway rules (${activeRules.length}):`);
activeRules.forEach((r, idx) => console.log(`  ${idx + 1}. ${r}`));

await notifyWebhook(
  `CF Gateway Rule Create finished (${activeRules.length} active rule(s): ${activeRules.join(", ")})`,
);
