import dotenv from "dotenv";
import {
  DEFAULT_DANGEROUS_FILE_EXTENSIONS,
  DEFAULT_SECURITY_CATEGORY_IDS,
  LIST_PREFIXES,
  RECOMMENDED_ALLOWLIST_URLS,
  RECOMMENDED_GENERAL_BLOCKLIST_URLS,
  RECOMMENDED_SECURITY_BLOCKLIST_URLS,
  RECOMMENDED_SECURITY_IP_BLOCKLIST_URLS,
  RULE_NAMES,
} from "../config/security.js";

dotenv.config();

if (process.env.CLOUDFLARE_API_KEY) {
  console.warn(
    "Using Global API Key is very risky for your Cloudflare account. It is strongly recommended to create an API Token with scoped permissions instead.",
  );
}

const parseBoolEnv = (value, defaultValue = false) => {
  if (value === undefined || value === "") return defaultValue;
  const normalized = String(value).trim().toLowerCase();
  return normalized === "1" || normalized === "true" || normalized === "yes";
};

const parseUrlListEnv = (value) =>
  value
    ? value
        .split("\n")
        .map((x) => x.trim())
        .filter(Boolean)
    : undefined;

const parseIntListEnv = (value, fallback) => {
  if (!value || !value.trim()) return fallback;
  const parsed = value
    .split(/[,\s]+/)
    .map((x) => parseInt(x.trim(), 10))
    .filter((x) => Number.isInteger(x) && x > 0);
  return parsed.length ? parsed : fallback;
};

const parseStringListEnv = (value, fallback) => {
  if (!value || !value.trim()) return fallback;
  const parsed = value
    .split(/[,\s]+/)
    .map((x) => x.trim().toLowerCase().replace(/^\./, ""))
    .filter(Boolean);
  return parsed.length ? parsed : fallback;
};

export const API_KEY = process.env.CLOUDFLARE_API_KEY;
export const API_TOKEN = process.env.CLOUDFLARE_API_TOKEN;
export const ACCOUNT_ID = process.env.CLOUDFLARE_ACCOUNT_ID;
export const ACCOUNT_EMAIL = process.env.CLOUDFLARE_ACCOUNT_EMAIL;
export const ABUSECH_AUTH_KEY = process.env.ABUSECH_AUTH_KEY?.trim() || "";

const parsedListLimit = parseInt(process.env.CLOUDFLARE_LIST_ITEM_LIMIT, 10);
export const LIST_ITEM_LIMIT =
  Number.isInteger(parsedListLimit) && parsedListLimit > 0
    ? parsedListLimit
    : 300000;

export const LIST_ITEM_SIZE = 1000;

export const API_HOST = "https://api.cloudflare.com/client/v4";

export const DRY_RUN = parseBoolEnv(process.env.DRY_RUN, false);
export const DELETION_ENABLED = parseBoolEnv(
  process.env.CGPS_DELETION_ENABLED,
  false,
);
export const BLOCK_PAGE_ENABLED = parseBoolEnv(
  process.env.BLOCK_PAGE_ENABLED,
  true,
);
export const DEBUG = parseBoolEnv(process.env.DEBUG, false);

// Modular protection toggles
// Enabled by default: DNS Native Security, DNS Security Lists, General Lists (remaining quota), HTTP Security Categories
export const ENABLE_DNS_SECURITY_CATEGORIES = parseBoolEnv(
  process.env.ENABLE_DNS_SECURITY_CATEGORIES,
  true,
);
export const ENABLE_SECURITY_LISTS = parseBoolEnv(
  process.env.ENABLE_SECURITY_LISTS,
  true,
);
export const ENABLE_GENERAL_LISTS = parseBoolEnv(
  process.env.ENABLE_GENERAL_LISTS,
  true,
);
export const ENABLE_HTTP_SECURITY_CATEGORIES = parseBoolEnv(
  process.env.ENABLE_HTTP_SECURITY_CATEGORIES,
  true,
);

// Opt-in toggles (off by default to prevent accidental disruption until explicitly enabled)
export const ENABLE_L4_IP_BLOCKLIST = parseBoolEnv(
  process.env.ENABLE_L4_IP_BLOCKLIST,
  false,
);
export const ENABLE_HTTP_DANGEROUS_DOWNLOADS = parseBoolEnv(
  process.env.ENABLE_HTTP_DANGEROUS_DOWNLOADS,
  false,
);
export const BLOCK_BASED_ON_SNI = parseBoolEnv(
  process.env.BLOCK_BASED_ON_SNI,
  false,
);

export const SECURITY_CATEGORY_IDS = parseIntListEnv(
  process.env.SECURITY_CATEGORY_IDS,
  DEFAULT_SECURITY_CATEGORY_IDS,
);

export const DANGEROUS_FILE_EXTENSIONS = parseStringListEnv(
  process.env.DANGEROUS_FILE_EXTENSIONS,
  DEFAULT_DANGEROUS_FILE_EXTENSIONS,
);

export const CLOUDFLARE_RATE_LIMITING_COOLDOWN_TIME = 2 * 60 * 1000;
export const RATE_LIMITING_HTTP_ERROR_CODE = 429;

export const PROCESSING_FILENAME = {
  ALLOWLIST: "allowlist.txt",
  CUSTOM_ALLOWLIST: "custom_allowlist.txt",
  SECURITY_BLOCKLIST: "security_blocklist.txt",
  SECURITY_IP_BLOCKLIST: "security_ip_blocklist.txt",
  GENERAL_BLOCKLIST: "general_blocklist.txt",
  // Legacy filenames kept for backward compatibility
  BLOCKLIST: "blocklist.txt",
  OLD_ALLOWLIST: "whitelist.csv",
  OLD_BLOCKLIST: "input.csv",
};

export const LIST_TYPE = {
  ALLOWLIST: "allowlist",
  BLOCKLIST: "blocklist",
  SECURITY: "security",
  SECURITY_IP: "security-ip",
  GENERAL: "general",
};

export const USER_DEFINED_ALLOWLIST_URLS = parseUrlListEnv(
  process.env.ALLOWLIST_URLS,
);
export const USER_DEFINED_SECURITY_BLOCKLIST_URLS = parseUrlListEnv(
  process.env.SECURITY_BLOCKLIST_URLS,
);
export const USER_DEFINED_SECURITY_IP_BLOCKLIST_URLS = parseUrlListEnv(
  process.env.SECURITY_IP_BLOCKLIST_URLS,
);
export const USER_DEFINED_GENERAL_BLOCKLIST_URLS = parseUrlListEnv(
  process.env.GENERAL_BLOCKLIST_URLS || process.env.BLOCKLIST_URLS,
);

// Re-export config values for convenience and backward compatibility
export {
  LIST_PREFIXES,
  RULE_NAMES,
  RECOMMENDED_ALLOWLIST_URLS,
  RECOMMENDED_SECURITY_BLOCKLIST_URLS,
  RECOMMENDED_SECURITY_IP_BLOCKLIST_URLS,
  RECOMMENDED_GENERAL_BLOCKLIST_URLS,
};

export const RECOMMENDED_BLOCKLIST_URLS = [
  ...RECOMMENDED_SECURITY_BLOCKLIST_URLS,
  ...RECOMMENDED_GENERAL_BLOCKLIST_URLS,
];
