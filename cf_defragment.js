import { BLOCK_REASONS, LIST_PREFIXES, RULE_NAMES } from "./config/security.js";
import {
  defragmentZeroTrustLists,
  deleteZeroTrustListsOneByOne,
  getZeroTrustLists,
  getZeroTrustRules,
  upsertZeroTrustDNSRule,
  upsertZeroTrustIPRule,
  upsertZeroTrustSNIRule,
} from "./lib/api.js";
import {
  BLOCK_BASED_ON_SNI,
  ENABLE_GENERAL_LISTS,
  ENABLE_L4_IP_BLOCKLIST,
  ENABLE_SECURITY_LISTS,
} from "./lib/constants.js";
import { notifyWebhook } from "./lib/utils.js";

const [{ result: initialLists = [] }, { result: existingRules = [] }] =
  await Promise.all([getZeroTrustLists(), getZeroTrustRules()]);

const categories = [
  {
    prefix: LIST_PREFIXES.SECURITY_DOMAIN,
    enabled: ENABLE_SECURITY_LISTS,
    dnsRuleName: RULE_NAMES.DNS_SECURITY_LISTS,
    dnsBlockReason: BLOCK_REASONS.DNS_SECURITY_LISTS,
    sniRuleName: RULE_NAMES.L4_SNI_SECURITY,
    sniBlockReason: BLOCK_REASONS.L4_SNI_SECURITY,
    isIp: false,
  },
  {
    prefix: LIST_PREFIXES.SECURITY_IP,
    enabled: ENABLE_L4_IP_BLOCKLIST,
    ipRuleName: RULE_NAMES.L4_SECURITY_IP,
    ipBlockReason: BLOCK_REASONS.L4_SECURITY_IP,
    isIp: true,
  },
  {
    prefix: LIST_PREFIXES.GENERAL_DOMAIN,
    enabled: ENABLE_GENERAL_LISTS,
    dnsRuleName: RULE_NAMES.DNS_GENERAL_LISTS,
    dnsBlockReason: BLOCK_REASONS.DNS_GENERAL_LISTS,
    sniRuleName: RULE_NAMES.L4_SNI_GENERAL,
    sniBlockReason: BLOCK_REASONS.L4_SNI_GENERAL,
    isIp: false,
  },
  {
    prefix: LIST_PREFIXES.LEGACY,
    enabled: true,
    dnsRuleName: RULE_NAMES.LEGACY_PREFIX,
    dnsBlockReason: BLOCK_REASONS.DNS_GENERAL_LISTS,
    sniRuleName: `${RULE_NAMES.LEGACY_PREFIX} - SNI Based Filtering`,
    sniBlockReason: BLOCK_REASONS.L4_SNI_GENERAL,
    isIp: false,
  },
];

let workingLists = initialLists;
const summaries = [];

for (const category of categories) {
  const { emptyLists, nonEmptyLists, stats } = await defragmentZeroTrustLists(
    category.prefix,
    workingLists,
  );

  if (stats.chunks === 0) continue;

  if (emptyLists.length > 0) {
    console.log(`[${category.prefix}] Updating rules before deleting empty lists...`);
    if (category.isIp && category.enabled) {
      await upsertZeroTrustIPRule(nonEmptyLists, category.ipRuleName, {
        prefix: category.prefix,
        blockReason: category.ipBlockReason,
        existingRules,
      });
    } else if (!category.isIp && category.enabled) {
      await upsertZeroTrustDNSRule(nonEmptyLists, category.dnsRuleName, {
        prefix: category.prefix,
        blockReason: category.dnsBlockReason,
        existingRules,
      });

      if (BLOCK_BASED_ON_SNI) {
        await upsertZeroTrustSNIRule(nonEmptyLists, category.sniRuleName, {
          prefix: category.prefix,
          blockReason: category.sniBlockReason,
          existingRules,
        });
      }
    }

    console.log(`[${category.prefix}] Deleting ${emptyLists.length} empty list(s)...`);
    await deleteZeroTrustListsOneByOne(emptyLists);
    workingLists = nonEmptyLists;
  }

  console.log(
    `[${category.prefix}] Defragmented ${stats.chunks} -> ${stats.assignedLists} list(s), ` +
      `${stats.patches} patch(es), moved ${stats.entriesToMove} entries` +
      `${emptyLists.length ? `, deleted ${emptyLists.length} empty list(s)` : ""}`,
  );
  summaries.push(
    `${category.prefix}: ${stats.chunks}->${stats.assignedLists} lists (${stats.entriesToMove} moved)`,
  );
}

await notifyWebhook(
  summaries.length
    ? `CF Defragment finished — ${summaries.join(" | ")}`
    : "CF Defragment finished (no chunked CGPS lists found)",
);
