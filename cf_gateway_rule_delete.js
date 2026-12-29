import {
  deleteZeroTrustRule,
  getZeroTrustRules,
  isCgpsRule,
} from "./lib/api.js";
import { DELETION_ENABLED } from "./lib/constants.js";
import { notifyWebhook } from "./lib/utils.js";

if (!DELETION_ENABLED) {
  console.warn(
    "The rule deletion step is no longer needed to update filter lists, safely skipping. To proceed with deletion (e.g. to migrate from legacy rules or stop using CGPS), set CGPS_DELETION_ENABLED=true and re-run the script. Exiting.",
  );
  process.exit(0);
}

const { result: rules = [] } = await getZeroTrustRules();
const cgpsRules = rules.filter(({ name }) => isCgpsRule(name));

(async () => {
  if (!cgpsRules.length) {
    console.warn(
      "No CGPS rule(s) (new or legacy) found - this is not an issue if you haven't run the create script yet. Exiting.",
    );
    return;
  }

  for (const cgpsRule of cgpsRules) {
    console.log(`Deleting rule "${cgpsRule.name}"...`);
    await deleteZeroTrustRule(cgpsRule.id);
  }

  await notifyWebhook(
    `CF Gateway Rule Delete script finished running (${cgpsRules.length} rule(s) deleted)`,
  );
})();
