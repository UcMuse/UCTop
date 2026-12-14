// ساخت تازه ساب‌لینک UCTop.txt از سایت VPNBook
// در GitHub Actions هر ۸ ساعت اجرا می‌شود.
import { writeFile } from "node:fs/promises";
import { buildSubscription } from "./core.mjs";

const sub = await buildSubscription();
await writeFile(new URL("../UCTop.txt", import.meta.url), sub.content);
console.log(`configs=${sub.count} servers=${sub.servers.length}`);
if (sub.errors.length) console.log("errors:", sub.errors.join(" | "));
