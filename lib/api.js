import { BLOCK_REASONS, LIST_PREFIXES, RULE_NAMES } from "../config/security.js";
import { BLOCK_PAGE_ENABLED, DEBUG, LIST_ITEM_SIZE } from "./constants.js";
import { requestGateway } from "./helpers.js";

const NOW_STR = new Date().toISOString();

/**
 * Checks whether a list name belongs to a specific CGPS prefix
 * without colliding between prefixes like "CGPS Security" and "CGPS Security IP".
 * @param {string} name
 * @param {string} prefix
 * @returns {boolean}
 */
export const matchesListPrefix = (name, prefix) =>
  name === prefix || name.startsWith(`${prefix} - Chunk `);

/**
 * Checks whether a Zero Trust list is managed by CGPS (new or legacy).
 * @param {string} name
 * @returns {boolean}
 */
export const isCgpsList = (name) =>
  Object.values(LIST_PREFIXES).some((prefix) => matchesListPrefix(name, prefix));

/**
 * Checks whether a Zero Trust Gateway rule is managed by CGPS (new or legacy).
 * @param {string} name
 * @returns {boolean}
 */
export const isCgpsRule = (name) =>
  name.startsWith("CGPS - ") ||
  name.startsWith(RULE_NAMES.LEGACY_PREFIX) ||
  Object.values(RULE_NAMES).includes(name);

/**
 * Gets all Zero Trust lists across all pages.
 *
 * API docs: https://developers.cloudflare.com/api/operations/zero-trust-lists-list-zero-trust-lists
 * @returns {Promise<Object>}
 */
export const getZeroTrustLists = async () => {
  const allLists = [];
  const seenIds = new Set();
  let page = 1;
  const perPage = 100;

  while (true) {
    const response = await requestGateway(
      `/lists?page=${page}&per_page=${perPage}`,
      { method: "GET" },
    );
    const batch = response?.result || [];
    const newItems = batch.filter((item) => !seenIds.has(item.id));
    newItems.forEach((item) => {
      seenIds.add(item.id);
      allLists.push(item);
    });

    const totalCount = response?.result_info?.total_count;
    const totalPages = response?.result_info?.total_pages;
    if (
      batch.length === 0 ||
      newItems.length === 0 ||
      (totalCount !== undefined && allLists.length >= totalCount) ||
      (totalPages !== undefined && page >= totalPages) ||
      (totalCount === undefined &&
        totalPages === undefined &&
        batch.length !== perPage)
    ) {
      return { ...response, result: allLists };
    }
    page++;
  }
};

/**
 * Gets Zero Trust list items
 *
 * API docs: https://developers.cloudflare.com/api/operations/zero-trust-lists-zero-trust-list-items
 * @param {string} id The id of the list.
 * @returns {Promise<Object>}
 */
const getZeroTrustListItems = (id) =>
  requestGateway(`/lists/${id}/items?per_page=${LIST_ITEM_SIZE}`, {
    method: "GET",
  });

/**
 * Creates a Zero Trust list.
 *
 * API docs: https://developers.cloudflare.com/api/operations/zero-trust-lists-create-zero-trust-list
 * @param {string} name The name of the list.
 * @param {Object[]} items The items in the list.
 * @param {string} items[].value The domain or IP of an entry.
 * @param {"DOMAIN"|"IP"} [type="DOMAIN"] The Zero Trust list type.
 * @returns {Promise}
 */
const createZeroTrustList = (name, items, type = "DOMAIN") =>
  requestGateway(`/lists`, {
    method: "POST",
    body: JSON.stringify({
      name,
      type,
      items,
    }),
  });

/**
 * Patches an existing list. Remove/append entries to the list.
 *
 * API docs: https://developers.cloudflare.com/api/operations/zero-trust-lists-patch-zero-trust-list
 * @param {string} listId The ID of the list to patch
 * @param {Object} patch The changes to make
 * @param {string[]} [patch.remove] A list of the item values you want to remove.
 * @param {Object[]} [patch.append] Items to add to the list.
 * @param {string} patch.append[].value The value of an entry.
 * @returns
 */
const patchExistingList = (listId, patch) =>
  requestGateway(`/lists/${listId}`, {
    method: "PATCH",
    body: JSON.stringify(patch),
  });

/**
 * Synchronize Zero Trust lists for a given category prefix and list type.
 * Compares the entries in the existing lists with the desired items.
 * Removes stale entries, appends new entries into available space first,
 * and creates new chunk lists only when needed.
 * @param {string[]} items The domains or IPs.
 * @param {Object} [options]
 * @param {string} [options.prefix] List name prefix (e.g. "CGPS Security", "CGPS General").
 * @param {"DOMAIN"|"IP"} [options.type="DOMAIN"] Zero Trust list type.
 * @param {Object[]} [options.existingLists] Optional cached lists from getZeroTrustLists().
 */
export const synchronizeZeroTrustLists = async (
  items,
  {
    prefix = LIST_PREFIXES.LEGACY,
    type = "DOMAIN",
    existingLists = undefined,
  } = {},
) => {
  const itemSet = new Set(items);

  let lists = existingLists;
  if (!lists) {
    console.log(`Checking existing lists for "${prefix}"...`);
    const response = await getZeroTrustLists();
    lists = response.result || [];
  }

  const cgpsLists = lists.filter(({ name }) => matchesListPrefix(name, prefix));
  console.log(
    `[${prefix}] Found ${cgpsLists.length} existing list(s). Calculating diffs for ${items.length} ${type} item(s)...`,
  );

  const entriesByList = {};
  // Do this sequentially to avoid rate-limits
  for (let i = 0; i < cgpsLists.length; i++) {
    const list = cgpsLists[i];
    const { result: listItems, result_info } = await getZeroTrustListItems(
      list.id,
    );
    if (result_info?.total_count > LIST_ITEM_SIZE) {
      console.log(
        `List ${list.name} contains more entries than LIST_ITEM_SIZE. Checking only the first ${LIST_ITEM_SIZE} entries.`,
      );
    }
    entriesByList[list.id] = listItems?.map((item) => item.value) || [];
    if ((i + 1) % 25 === 0 || i + 1 === cgpsLists.length) {
      console.log(`[${prefix}] Checked ${i + 1}/${cgpsLists.length} existing list(s)...`);
    }
  }

  // Extract all list entries into a map, keyed by value, pointing to the first list.
  // Any duplicate occurrence of the same value in another chunk is scheduled for removal.
  const existingEntries = {};
  const removalPatches = {};
  let totalRemovals = 0;

  for (const [listId, values] of Object.entries(entriesByList)) {
    for (const value of values) {
      if (!itemSet.has(value) || existingEntries[value]) {
        removalPatches[listId] = removalPatches[listId] || { remove: [] };
        removalPatches[listId].remove.push(value);
        totalRemovals++;
      } else {
        existingEntries[value] = listId;
      }
    }
  }

  const toAdd = items.filter((value) => !existingEntries[value]);

  console.log(
    `[${prefix}] ${totalRemovals} removals, ${toAdd.length} additions to make`,
  );

  const patches = Object.fromEntries(
    Object.entries(removalPatches).map(([listId, patch]) => {
      const spaceInList =
        LIST_ITEM_SIZE - (entriesByList[listId].length - patch.remove.length);
      const append = Array(Math.max(0, spaceInList))
        .fill(0)
        .map(() => toAdd.shift())
        .filter(Boolean)
        .map((value) => ({ value, description: NOW_STR }));
      return [listId, { ...patch, append }];
    }),
  );

  if (toAdd.length) {
    const unpatchedListIds = Object.keys(entriesByList).filter(
      (listId) => !patches[listId],
    );
    unpatchedListIds.forEach((listId) => {
      const spaceInList = LIST_ITEM_SIZE - entriesByList[listId].length;
      if (spaceInList > 0) {
        const append = Array(spaceInList)
          .fill(0)
          .map(() => toAdd.shift())
          .filter(Boolean)
          .map((value) => ({ value, description: NOW_STR }));

        if (append.length) {
          patches[listId] = { append };
        }
      }
    });
  }

  for (const [listId, patch] of Object.entries(patches)) {
    const appends = patch.append ? patch.append.length : 0;
    const removals = patch.remove ? patch.remove.length : 0;
    const listName = cgpsLists.find((list) => list.id === listId)?.name || listId;
    console.log(
      `Updating list "${listName}"${appends ? `, ${appends} additions` : ""}${removals ? `, ${removals} removals` : ""}`,
    );
    await patchExistingList(listId, patch);
  }

  if (toAdd.length) {
    const chunkPrefix = `${prefix} - Chunk `;
    const nextListNumber =
      Math.max(
        0,
        ...cgpsLists
          .map((list) => parseInt(list.name.replace(chunkPrefix, ""), 10))
          .filter((x) => Number.isInteger(x)),
      ) + 1;
    await createZeroTrustListsOneByOne(toAdd, nextListNumber, { prefix, type });
  }
};

/**
 * Defragment Zero Trust lists for a specific CGPS prefix.
 * Sorts entries by timestamp stored in description so older, more stable
 * entries live in earlier chunks.
 * @param {string} [prefix] List prefix to defragment.
 * @param {Object[]} [existingLists] Optional pre-fetched lists.
 * @returns {Promise<Object>}
 */
export const defragmentZeroTrustLists = async (
  prefix = LIST_PREFIXES.LEGACY,
  existingLists = undefined,
) => {
  let lists = existingLists;
  if (!lists) {
    console.log(`Checking existing lists for "${prefix}"...`);
    const response = await getZeroTrustLists();
    lists = response.result || [];
  }

  const chunkPrefix = `${prefix} - Chunk `;
  const cgpsLists = lists.filter(({ name }) => name.startsWith(chunkPrefix));

  if (!cgpsLists.length) {
    return {
      prefix,
      emptyLists: [],
      nonEmptyLists: lists,
      stats: {
        assignedLists: 0,
        emptyLists: 0,
        nonEmptyLists: 0,
        entriesToMove: 0,
        patches: 0,
        allEntries: 0,
        chunks: 0,
      },
    };
  }

  console.log(
    `[${prefix}] Found ${cgpsLists.length} existing chunk list(s). Downloading...`,
  );

  cgpsLists.sort((a, b) => {
    const aNum = parseInt(a.name.replace(chunkPrefix, ""), 10);
    const bNum = parseInt(b.name.replace(chunkPrefix, ""), 10);
    return aNum - bNum;
  });

  const allEntries = [];
  for (const list of cgpsLists) {
    const { result: listItems } = await getZeroTrustListItems(list.id);
    const itemsWithOriginListId =
      listItems?.map((item) => ({
        ...item,
        originListId: list.id,
        description: isNaN(new Date(item.description))
          ? NOW_STR
          : item.description,
      })) || [];
    allEntries.push(...itemsWithOriginListId);
  }

  console.log(
    `[${prefix}] Found ${allEntries.length} entries in ${cgpsLists.length} list(s)`,
  );

  allEntries.sort((a, b) => {
    const createdAtA = new Date(a.description);
    const createdAtB = new Date(b.description);
    if (createdAtA.getTime() === createdAtB.getTime()) {
      return a.value.localeCompare(b.value);
    }
    return createdAtA - createdAtB;
  });

  const assignedEntries = allEntries.map((entry, index) => {
    const listIndex = Math.floor(index / LIST_ITEM_SIZE);
    const assignedListId = cgpsLists[listIndex]?.id || null;
    if (!assignedListId) {
      throw new Error(
        `Unable to resolve list for entry ${index}, have only ${cgpsLists.length} lists`,
      );
    }
    return { ...entry, assignedListId };
  });

  const entriesToMove = assignedEntries.filter(
    (entry) => entry.originListId !== entry.assignedListId,
  );

  const patches = {};
  for (const entry of entriesToMove) {
    const { originListId, assignedListId, ...gatewayItem } = entry;
    if (!patches[originListId]) {
      patches[originListId] = { append: [], remove: [] };
    }
    patches[originListId].remove.push(gatewayItem.value);

    if (!patches[assignedListId]) {
      patches[assignedListId] = { append: [], remove: [] };
    }
    patches[assignedListId].append.push(gatewayItem);
  }

  console.log(
    `[${prefix}] Found ${Object.keys(patches).length} patch(es) to make, moving ${entriesToMove.length} entries...`,
  );

  for (const [listId, patch] of Object.entries(patches)) {
    const appends = patch.append ? patch.append.length : 0;
    const removals = patch.remove ? patch.remove.length : 0;
    const listName = cgpsLists.find((list) => list.id === listId)?.name || listId;
    console.log(
      `Updating list "${listName}"${appends ? `, ${appends} additions` : ""}${removals ? `, ${removals} removals` : ""}`,
    );
    await patchExistingList(listId, patch);
  }

  const assignedLists = new Set();
  assignedEntries.forEach((entry) => assignedLists.add(entry.assignedListId));

  const emptyLists = cgpsLists.filter((list) => !assignedLists.has(list.id));
  const nonEmptyLists = lists.filter(
    (list) => !emptyLists.some((emptyList) => emptyList.id === list.id),
  );

  return {
    prefix,
    emptyLists,
    nonEmptyLists,
    stats: {
      assignedLists: assignedLists.size,
      emptyLists: emptyLists.length,
      nonEmptyLists: nonEmptyLists.filter(({ name }) =>
        matchesListPrefix(name, prefix),
      ).length,
      entriesToMove: entriesToMove.length,
      patches: Object.keys(patches).length,
      allEntries: allEntries.length,
      chunks: cgpsLists.length,
    },
  };
};

/**
 * Creates Zero Trust lists sequentially.
 * @param {string[]} items The domains or IPs.
 * @param {Number} [startingListNumber=1] The chunk number to start from when naming lists.
 * @param {Object} [options]
 * @param {string} [options.prefix] List name prefix.
 * @param {"DOMAIN"|"IP"} [options.type="DOMAIN"] Zero Trust list type.
 */
export const createZeroTrustListsOneByOne = async (
  items,
  startingListNumber = 1,
  { prefix = LIST_PREFIXES.LEGACY, type = "DOMAIN" } = {},
) => {
  let totalListNumber = Math.ceil(items.length / LIST_ITEM_SIZE);

  for (
    let i = 0, listNumber = startingListNumber;
    i < items.length;
    i += LIST_ITEM_SIZE
  ) {
    const chunk = items
      .slice(i, i + LIST_ITEM_SIZE)
      .map((item) => ({ value: item, description: NOW_STR }));
    const listName = `${prefix} - Chunk ${listNumber}`;

    try {
      await createZeroTrustList(listName, chunk, type);
      totalListNumber--;
      listNumber++;

      console.log(`Created "${listName}" (${type}) - ${totalListNumber} left`);
    } catch (err) {
      console.error(`Could not create "${listName}" - ${err.toString()}`);
      throw err;
    }
  }
};

/**
 * Deletes a Zero Trust list.
 *
 * API docs: https://developers.cloudflare.com/api/operations/zero-trust-lists-delete-zero-trust-list
 * @param {string} id The ID of the list.
 * @returns {Promise<any>}
 */
const deleteZeroTrustList = (id) =>
  requestGateway(`/lists/${id}`, { method: "DELETE" });

/**
 * Deletes Zero Trust lists sequentially.
 * @param {Object[]} lists The lists to be deleted.
 * @param {string} lists[].id The ID of a list.
 * @param {string} lists[].name The name of a list.
 */
export const deleteZeroTrustListsOneByOne = async (lists) => {
  let totalListNumber = lists.length;

  for (const { id, name } of lists) {
    try {
      await deleteZeroTrustList(id);
      totalListNumber--;

      console.log(`Deleted "${name}" list - ${totalListNumber} left`);
    } catch (err) {
      console.error(`Could not delete "${name}" - ${err.toString()}`);
      throw err;
    }
  }
};

/**
 * Gets Zero Trust rules.
 *
 * API docs: https://developers.cloudflare.com/api/operations/zero-trust-gateway-rules-list-zero-trust-gateway-rules
 * @returns {Promise<Object>}
 */
export const getZeroTrustRules = () =>
  requestGateway("/rules", { method: "GET" });

/**
 * Builds rule_settings payload appropriate for the rule's filter layer.
 * Block page settings apply to DNS and HTTP rules, not L4 rules.
 * @param {string[]} filters
 * @param {string} blockReason
 */
const buildRuleSettings = (filters, blockReason) => {
  if (filters.includes("l4")) {
    return {};
  }
  return {
    block_page_enabled: BLOCK_PAGE_ENABLED,
    block_reason:
      blockReason ||
      "Blocked by CGPS, check your filter lists or custom_allowlist.txt if this was a mistake.",
  };
};

/**
 * Upserts a Zero Trust rule.
 * If a rule with the same name exists, updates it. Otherwise creates a new rule.
 * @param {string} wirefilterExpression The expression to be used for the rule.
 * @param {string} name The name of the rule.
 * @param {string[]} [filters=["dns"]] Possible values: ["dns"], ["http"], ["l4"], ["egress"].
 * @param {Object} [options]
 * @param {string} [options.blockReason] Custom block page reason.
 * @param {string} [options.description] Rule description.
 * @param {Object[]} [options.existingRules] Optional cached rules from getZeroTrustRules().
 * @returns {Promise<Object>}
 */
export const upsertZeroTrustRule = async (
  wirefilterExpression,
  name = RULE_NAMES.LEGACY_PREFIX,
  filters = ["dns"],
  { blockReason, description, existingRules } = {},
) => {
  let rules = existingRules;
  if (!rules) {
    const response = await getZeroTrustRules();
    rules = response.result || [];
  }

  const existingRule = rules.find((rule) => rule.name === name);
  if (existingRule) {
    if (DEBUG) console.log(`Found "${existingRule.name}" in rules, updating...`);
    return updateZeroTrustRule(existingRule.id, wirefilterExpression, name, filters, {
      blockReason,
      description,
    });
  }
  if (DEBUG) console.log(`No existing rule named "${name}", creating...`);
  return createZeroTrustRule(wirefilterExpression, name, filters, {
    blockReason,
    description,
  });
};

/**
 * Creates a Zero Trust rule.
 *
 * API docs: https://developers.cloudflare.com/api/operations/zero-trust-gateway-rules-create-zero-trust-gateway-rule
 */
export const createZeroTrustRule = async (
  wirefilterExpression,
  name = RULE_NAMES.LEGACY_PREFIX,
  filters = ["dns"],
  { blockReason, description } = {},
) => {
  try {
    await requestGateway("/rules", {
      method: "POST",
      body: JSON.stringify({
        name,
        description:
          description ||
          "Managed by Cloudflare Gateway Pi-hole Scripts (CGPS). Avoid renaming this rule.",
        enabled: true,
        action: "block",
        rule_settings: buildRuleSettings(filters, blockReason),
        filters,
        traffic: wirefilterExpression,
      }),
    });

    console.log(`Created rule "${name}" successfully`);
  } catch (err) {
    console.error(`Error occurred while creating rule "${name}" - ${err.toString()}`);
    throw err;
  }
};

/**
 * Updates a Zero Trust rule.
 *
 * API docs: https://developers.cloudflare.com/api/operations/zero-trust-gateway-rules-update-zero-trust-gateway-rule
 */
export const updateZeroTrustRule = async (
  id,
  wirefilterExpression,
  name = RULE_NAMES.LEGACY_PREFIX,
  filters = ["dns"],
  { blockReason, description } = {},
) => {
  try {
    await requestGateway(`/rules/${id}`, {
      method: "PUT",
      body: JSON.stringify({
        name,
        description:
          description ||
          "Managed by Cloudflare Gateway Pi-hole Scripts (CGPS). Avoid renaming this rule.",
        action: "block",
        enabled: true,
        rule_settings: buildRuleSettings(filters, blockReason),
        filters,
        traffic: wirefilterExpression,
      }),
    });

    console.log(`Updated existing rule "${name}" successfully`);
  } catch (err) {
    console.error(`Error occurred while updating rule "${name}" - ${err.toString()}`);
    throw err;
  }
};

/**
 * Deletes a Zero Trust rule.
 *
 * API docs: https://developers.cloudflare.com/api/operations/zero-trust-gateway-rules-delete-zero-trust-gateway-rule
 * @param {string} id The ID of the rule to be deleted.
 * @returns {Promise<Object>}
 */
export const deleteZeroTrustRule = async (id) => {
  try {
    await requestGateway(`/rules/${id}`, {
      method: "DELETE",
    });

    console.log("Deleted rule successfully");
  } catch (err) {
    console.error(`Error occurred while deleting rule - ${err.toString()}`);
    throw err;
  }
};

/**
 * Deletes a Zero Trust rule by name if it currently exists.
 * Used to cleanly remove rules when a toggle is disabled or has 0 lists.
 * @param {string} name
 * @param {Object[]} [existingRules]
 */
export const deleteZeroTrustRuleByName = async (name, existingRules) => {
  let rules = existingRules;
  if (!rules) {
    const response = await getZeroTrustRules();
    rules = response.result || [];
  }
  const existingRule = rules.find((rule) => rule.name === name);
  if (existingRule) {
    console.log(`Removing disabled/empty rule "${name}"...`);
    await deleteZeroTrustRule(existingRule.id);
    return true;
  }
  return false;
};

/**
 * Creates or Updates Zero Trust DNS rule for lists matching a given prefix.
 */
export const upsertZeroTrustDNSRule = async (
  lists,
  ruleName,
  {
    prefix = LIST_PREFIXES.LEGACY,
    blockReason = BLOCK_REASONS.DNS_GENERAL_LISTS,
    existingRules,
  } = {},
) => {
  const matchedLists = (lists || []).filter(({ name }) =>
    matchesListPrefix(name, prefix),
  );
  if (!matchedLists.length) {
    console.log(`No lists found for prefix "${prefix}", skipping DNS rule "${ruleName}".`);
    await deleteZeroTrustRuleByName(ruleName, existingRules);
    return false;
  }

  const wirefilterDNSExpression = matchedLists
    .map(({ id }) => `any(dns.domains[*] in $${id})`)
    .join(" or ");
  console.log(`Upserting DNS rule "${ruleName}" (${matchedLists.length} list(s))...`);
  await upsertZeroTrustRule(wirefilterDNSExpression, ruleName, ["dns"], {
    blockReason,
    existingRules,
  });
  return true;
};

/**
 * Creates or Updates Zero Trust L4 SNI rule for lists matching a given prefix.
 */
export const upsertZeroTrustSNIRule = async (
  lists,
  ruleName,
  {
    prefix = LIST_PREFIXES.LEGACY,
    blockReason = BLOCK_REASONS.L4_SNI_GENERAL,
    existingRules,
  } = {},
) => {
  const matchedLists = (lists || []).filter(({ name }) =>
    matchesListPrefix(name, prefix),
  );
  if (!matchedLists.length) {
    console.log(`No lists found for prefix "${prefix}", skipping SNI rule "${ruleName}".`);
    await deleteZeroTrustRuleByName(ruleName, existingRules);
    return false;
  }

  const wirefilterSNIExpression = matchedLists
    .map(({ id }) => `any(net.sni.domains[*] in $${id})`)
    .join(" or ");
  console.log(`Upserting L4 SNI rule "${ruleName}" (${matchedLists.length} list(s))...`);
  await upsertZeroTrustRule(wirefilterSNIExpression, ruleName, ["l4"], {
    blockReason,
    existingRules,
  });
  return true;
};

/**
 * Creates or Updates Zero Trust L4 IP blocklist rule for IP lists matching a given prefix.
 */
export const upsertZeroTrustIPRule = async (
  lists,
  ruleName,
  {
    prefix = LIST_PREFIXES.SECURITY_IP,
    blockReason = BLOCK_REASONS.L4_SECURITY_IP,
    existingRules,
  } = {},
) => {
  const matchedLists = (lists || []).filter(({ name }) =>
    matchesListPrefix(name, prefix),
  );
  if (!matchedLists.length) {
    console.log(`No IP lists found for prefix "${prefix}", skipping L4 IP rule "${ruleName}".`);
    await deleteZeroTrustRuleByName(ruleName, existingRules);
    return false;
  }

  const wirefilterIPExpression = matchedLists
    .map(({ id }) => `net.dst.ip in $${id}`)
    .join(" or ");
  console.log(`Upserting L4 IP rule "${ruleName}" (${matchedLists.length} list(s))...`);
  await upsertZeroTrustRule(wirefilterIPExpression, ruleName, ["l4"], {
    blockReason,
    existingRules,
  });
  return true;
};

/**
 * Creates or Updates Cloudflare Native Security Categories rule (DNS or HTTP).
 * @param {number[]} categoryIds Cloudflare Gateway security category IDs.
 * @param {string} ruleName
 * @param {"dns"|"http"} layer
 * @param {Object} [options]
 */
export const upsertZeroTrustSecurityCategoriesRule = async (
  categoryIds,
  ruleName,
  layer = "dns",
  { blockReason, existingRules } = {},
) => {
  if (!categoryIds || !categoryIds.length) {
    console.log(`No security category IDs configured, skipping "${ruleName}".`);
    return false;
  }

  const idsExpr = `{${categoryIds.join(" ")}}`;
  const expression =
    layer === "http"
      ? `any(http.request.uri.security_category[*] in ${idsExpr})`
      : `any(dns.security_category[*] in ${idsExpr})`;

  const defaultReason =
    layer === "http"
      ? BLOCK_REASONS.HTTP_SECURITY_CATEGORIES
      : BLOCK_REASONS.DNS_SECURITY_CATEGORIES;

  console.log(
    `Upserting ${layer.toUpperCase()} Native Security Categories rule "${ruleName}" (${categoryIds.length} categories)...`,
  );
  await upsertZeroTrustRule(expression, ruleName, [layer], {
    blockReason: blockReason || defaultReason,
    description: `Cloudflare native security categories (${layer.toUpperCase()}) managed by CGPS.`,
    existingRules,
  });
  return true;
};

/**
 * Creates or Updates HTTP Dangerous File Downloads rule.
 * Blocks high-risk executable/script downloads at the HTTP inspection layer.
 * @param {string[]} extensions File extensions without leading dots.
 * @param {string} ruleName
 * @param {Object} [options]
 */
export const upsertZeroTrustDangerousDownloadsRule = async (
  extensions,
  ruleName = RULE_NAMES.HTTP_DANGEROUS_DOWNLOADS,
  {
    blockReason = BLOCK_REASONS.HTTP_DANGEROUS_DOWNLOADS,
    existingRules,
  } = {},
) => {
  if (!extensions || !extensions.length) {
    console.log(`No dangerous extensions configured, skipping "${ruleName}".`);
    return false;
  }

  const escaped = extensions
    .map((ext) => ext.replace(/[^a-z0-9]/gi, ""))
    .filter(Boolean);
  const expression = `http.request.uri.path matches "(?i)\\\\.(${escaped.join("|")})$"`;

  console.log(
    `Upserting HTTP Dangerous File Downloads rule "${ruleName}" (${escaped.length} extensions)...`,
  );
  await upsertZeroTrustRule(expression, ruleName, ["http"], {
    blockReason,
    description:
      "Blocks high-risk executable and script file downloads (ransomware/malware protection) managed by CGPS.",
    existingRules,
  });
  return true;
};
