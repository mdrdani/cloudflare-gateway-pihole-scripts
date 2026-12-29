import {
  deleteZeroTrustListsOneByOne,
  getZeroTrustLists,
  isCgpsList,
} from "./lib/api.js";
import { DELETION_ENABLED } from "./lib/constants.js";
import { notifyWebhook } from "./lib/utils.js";

if (!DELETION_ENABLED) {
  console.warn(
    "The list deletion step is no longer needed to update filter lists, safely skipping. To proceed with deletion (e.g. to migrate from legacy lists or stop using CGPS), set CGPS_DELETION_ENABLED=true and re-run the script. Exiting.",
  );
  process.exit(0);
}

(async () => {
  const { result: lists } = await getZeroTrustLists();

  if (!lists) {
    console.warn(
      "No file lists found - this is not an issue if it's your first time running this script. Exiting.",
    );
    return;
  }

  const cgpsLists = lists.filter(({ name }) => isCgpsList(name));

  if (!cgpsLists.length) {
    console.warn(
      "No CGPS lists (Security, Security IP, General, or Legacy) found. Exiting.",
    );
    return;
  }

  console.log(
    `Got ${lists.length} lists, ${cgpsLists.length} of which are CGPS lists (new + legacy) that will be deleted.`,
  );

  console.log(`Deleting ${cgpsLists.length} lists...`);

  await deleteZeroTrustListsOneByOne(cgpsLists);
  await notifyWebhook(
    `CF List Delete script finished running (${cgpsLists.length} lists deleted)`,
  );
})();
