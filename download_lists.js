import { existsSync } from "node:fs";
import { unlink } from "node:fs/promises";
import { resolve } from "node:path";

import {
  ABUSECH_AUTH_KEY,
  ENABLE_GENERAL_LISTS,
  ENABLE_L4_IP_BLOCKLIST,
  ENABLE_SECURITY_LISTS,
  LIST_TYPE,
  PROCESSING_FILENAME,
  RECOMMENDED_ALLOWLIST_URLS,
  RECOMMENDED_GENERAL_BLOCKLIST_URLS,
  RECOMMENDED_SECURITY_BLOCKLIST_URLS,
  RECOMMENDED_SECURITY_IP_BLOCKLIST_URLS,
  USER_DEFINED_ALLOWLIST_URLS,
  USER_DEFINED_GENERAL_BLOCKLIST_URLS,
  USER_DEFINED_SECURITY_BLOCKLIST_URLS,
  USER_DEFINED_SECURITY_IP_BLOCKLIST_URLS,
} from "./lib/constants.js";
import { downloadFiles } from "./lib/utils.js";

const redactSecrets = (text) =>
  ABUSECH_AUTH_KEY ? text.replaceAll(ABUSECH_AUTH_KEY, "***") : text;

const abuseChSecurityUrls = ABUSECH_AUTH_KEY
  ? [
      `https://urlhaus-api.abuse.ch/v2/files/exports/${ABUSECH_AUTH_KEY}/hostfile.txt`,
      `https://threatfox-api.abuse.ch/v2/files/exports/${ABUSECH_AUTH_KEY}/hostfile.txt`,
    ]
  : [];

const allowlistUrls = USER_DEFINED_ALLOWLIST_URLS || RECOMMENDED_ALLOWLIST_URLS;
const securityUrls =
  USER_DEFINED_SECURITY_BLOCKLIST_URLS || [
    ...RECOMMENDED_SECURITY_BLOCKLIST_URLS,
    ...abuseChSecurityUrls,
  ];
const securityIpUrls =
  USER_DEFINED_SECURITY_IP_BLOCKLIST_URLS ||
  RECOMMENDED_SECURITY_IP_BLOCKLIST_URLS;
const generalUrls =
  USER_DEFINED_GENERAL_BLOCKLIST_URLS || RECOMMENDED_GENERAL_BLOCKLIST_URLS;

const listType = process.argv[2];

const downloadLists = async (label, filename, urls) => {
  const filePath = resolve(`./${filename}`);

  if (existsSync(filePath)) {
    await unlink(filePath);
  }

  if (!urls || !urls.length) {
    console.log(`[${label}] No URLs configured, skipping.`);
    return;
  }

  try {
    const { failedUrls } = await downloadFiles(filePath, urls);

    console.log(
      `\n[${label}] Done. ${filename} contains merged data from ${urls.length - failedUrls.length}/${urls.length} source(s):`,
    );
    console.log(
      urls.reduce(
        (previous, current, index) =>
          previous + `  ${index + 1}. ${redactSecrets(current)}\n`,
        "",
      ),
    );
    if (failedUrls.length) {
      console.warn(
        `[${label}] ${failedUrls.length} source(s) failed and were skipped.`,
      );
    }
  } catch (err) {
    console.error(`An error occurred while processing ${filename}:\n`, err);
    console.error("URLs:\n", urls);
    throw err;
  }
};

const downloadAllBlocklists = async () => {
  if (ENABLE_SECURITY_LISTS) {
    await downloadLists(
      "Security Domains",
      PROCESSING_FILENAME.SECURITY_BLOCKLIST,
      securityUrls,
    );
  } else {
    console.log("[Security Domains] Disabled via ENABLE_SECURITY_LISTS=0, skipping.");
  }

  if (ENABLE_L4_IP_BLOCKLIST) {
    await downloadLists(
      "Security C2 IPs",
      PROCESSING_FILENAME.SECURITY_IP_BLOCKLIST,
      securityIpUrls,
    );
  } else {
    console.log("[Security C2 IPs] Disabled via ENABLE_L4_IP_BLOCKLIST=0, skipping.");
  }

  if (ENABLE_GENERAL_LISTS) {
    await downloadLists(
      "General (Ads & Gambling)",
      PROCESSING_FILENAME.GENERAL_BLOCKLIST,
      generalUrls,
    );
  } else {
    console.log("[General] Disabled via ENABLE_GENERAL_LISTS=0, skipping.");
  }
};

switch (listType) {
  case LIST_TYPE.ALLOWLIST: {
    await downloadLists("Allowlist", PROCESSING_FILENAME.ALLOWLIST, allowlistUrls);
    break;
  }
  case LIST_TYPE.SECURITY: {
    await downloadLists(
      "Security Domains",
      PROCESSING_FILENAME.SECURITY_BLOCKLIST,
      securityUrls,
    );
    break;
  }
  case LIST_TYPE.SECURITY_IP: {
    await downloadLists(
      "Security C2 IPs",
      PROCESSING_FILENAME.SECURITY_IP_BLOCKLIST,
      securityIpUrls,
    );
    break;
  }
  case LIST_TYPE.GENERAL: {
    await downloadLists(
      "General (Ads & Gambling)",
      PROCESSING_FILENAME.GENERAL_BLOCKLIST,
      generalUrls,
    );
    break;
  }
  case LIST_TYPE.BLOCKLIST: {
    await downloadAllBlocklists();
    break;
  }
  default: {
    await downloadLists("Allowlist", PROCESSING_FILENAME.ALLOWLIST, allowlistUrls);
    await downloadAllBlocklists();
  }
}
