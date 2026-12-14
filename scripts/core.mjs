// هسته مشترک: گرفتن صفحه VPNBook، ساخت کانفیگ‌ها و خروجی ساب‌لینک.
// هم ورکر کلودفلر از آن استفاده می‌کند، هم تست محلی.

export const PAGE_URL = "https://www.vpnbook.com/freevpn/openvpn";
export const API_URL = "https://www.vpnbook.com/api/openvpn";

// هر چهار حالت برای هر سرور
export const PROTOCOLS = [
  { id: "udp25000", proto: "udp", port: 25000 },
  { id: "udp53", proto: "udp", port: 53 },
  { id: "tcp443", proto: "tcp", port: 443 },
  { id: "tcp80", proto: "tcp", port: 80 },
];

const COUNTRY = { us: "US", ca: "CA", uk: "GB", de: "DE", fr: "FR" };

const HEADERS = {
  "user-agent":
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0 Safari/537.36",
  accept: "text/html,application/xhtml+xml,*/*",
};

function stripTags(s) {
  return s.replace(/<[^>]*>/g, " ").replace(/\s+/g, " ").trim();
}

// نام کاربری و رمز از صفحه خوانده می‌شود؛ با عوض‌شدن رمز، خروجی خودش عوض می‌شود.
export function parseCredentials(html) {
  const text = stripTags(html);
  const user =
    text.match(/Username[:\s]+([A-Za-z0-9._-]+)/i)?.[1] || "vpnbook";
  const pass =
    text.match(/Password[:\s]+([A-Za-z0-9._!@#$%^&*+-]+)/i)?.[1] ||
    html.match(/Password[\s\S]{0,300}?<code[^>]*>([^<]+)<\/code>/i)?.[1]?.trim();
  if (!pass) throw new Error("رمز در صفحه پیدا نشد");
  return { username: user.replace(/\.+$/, ""), password: pass.replace(/\.+$/, "") };
}

// سرورها از خود صفحه خوانده می‌شوند تا اگر سروری عوض شد، ورکر خودش بفهمد.
// آی‌پی هر سرور هم اگر در صفحه باشد از همان‌جا برداشته می‌شود.
export function parseServers(html) {
  const found = new Map();
  const re = /\b([a-z]{2})(\d+)\.vpnbook\.com\b/g;
  let m;
  while ((m = re.exec(html)) !== null) {
    const hostname = m[0];
    if (found.has(hostname)) continue;
    // آی‌پی نزدیک نام سرور در داده‌های صفحه (اگر باشد)
    const around = html.slice(Math.max(0, m.index - 200), m.index + 300);
    const ip = around.match(/\b(?:\d{1,3}\.){3}\d{1,3}\b/)?.[0] || null;
    found.set(hostname, {
      hostname,
      country: COUNTRY[m[1]] || m[1].toUpperCase(),
      ip,
    });
  }
  const servers = [...found.values()];
  if (!servers.length) throw new Error("هیچ سروری در صفحه پیدا نشد");
  return servers;
}

// اگر آی‌پی در صفحه نبود، با DNS روی HTTPS پیداش می‌کنیم.
async function resolveIp(hostname) {
  const r = await fetch(
    `https://cloudflare-dns.com/dns-query?name=${encodeURIComponent(hostname)}&type=A`,
    { headers: { accept: "application/dns-json" } },
  );
  if (!r.ok) throw new Error(`DNS برای ${hostname} جواب نداد: ${r.status}`);
  const j = await r.json();
  const ip = (j.Answer || []).find((a) => a.type === 1)?.data;
  if (!ip) throw new Error(`آی‌پی ${hostname} پیدا نشد`);
  return ip;
}

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

async function fetchOvpn(server, protocol) {
  const ip = server.ip || (await resolveIp(server.hostname));
  const url =
    `${API_URL}?hostname=${encodeURIComponent(server.hostname)}` +
    `&protocol=${protocol.id}&ip=${encodeURIComponent(ip)}`;
  let lastError;
  for (let attempt = 1; attempt <= 5; attempt++) {
    try {
      const r = await fetch(url, { headers: HEADERS });
      if (!r.ok) throw new Error(`${server.hostname} ${protocol.id}: ${r.status}`);
      const text = await r.text();
      if (!/^\s*client\b/m.test(text) || !text.includes("remote ")) {
        throw new Error(`${server.hostname} ${protocol.id}: خروجی کانفیگ نیست`);
      }
      return text;
    } catch (e) {
      lastError = e;
      if (attempt < 5) await sleep(attempt * 2000);
    }
  }
  throw lastError;
}

// اجرای هم‌زمان محدود، تا سایت درخواست‌ها را رد نکند.
async function mapLimit(items, limit, fn) {
  const results = new Array(items.length);
  let next = 0;
  async function worker() {
    while (next < items.length) {
      const i = next++;
      try {
        results[i] = { status: "fulfilled", value: await fn(items[i]) };
      } catch (reason) {
        results[i] = { status: "rejected", reason };
      }
    }
  }
  await Promise.all(Array.from({ length: Math.min(limit, items.length) }, worker));
  return results;
}

// نام کاربری و رمز داخل خود کانفیگ گذاشته می‌شود.
export function embedCredentials(ovpn, { username, password }) {
  // سایت برای هر پروتکل dev tun0 تا tun3 می‌دهد؛ به شکل استاندارد dev tun درمی‌آوریم.
  ovpn = ovpn.replace(/^dev tun\d+$/m, "dev tun");
  const block = `<auth-user-pass>\n${username}\n${password}\n</auth-user-pass>`;
  if (/^#?\s*auth-user-pass.*$/m.test(ovpn)) {
    return ovpn.replace(/^#?\s*auth-user-pass.*$/m, block);
  }
  return ovpn.replace(/^(client.*)$/m, `$1\n${block}`);
}

export function toBase64(text) {
  const bytes = new TextEncoder().encode(text);
  let bin = "";
  const CHUNK = 0x8000;
  for (let i = 0; i < bytes.length; i += CHUNK) {
    bin += String.fromCharCode(...bytes.subarray(i, i + CHUNK));
  }
  return btoa(bin);
}

// خروجی نهایی: هر خط proto:CC:base64(ovpn)
export async function buildSubscription() {
  const page = await fetch(PAGE_URL, { headers: HEADERS });
  if (!page.ok) throw new Error(`صفحه VPNBook جواب نداد: ${page.status}`);
  const html = await page.text();

  const credentials = parseCredentials(html);
  const servers = parseServers(html);

  const jobs = [];
  for (const server of servers) {
    for (const protocol of PROTOCOLS) jobs.push({ server, protocol });
  }
  const results = await mapLimit(jobs, 4, async ({ server, protocol }) => ({
    server,
    protocol,
    line: `${protocol.proto}:${server.country}:${toBase64(
      embedCredentials(await fetchOvpn(server, protocol), credentials),
    )}`,
  }));
  const lines = [];
  const errors = [];
  for (const r of results) {
    if (r.status === "fulfilled") lines.push(r.value.line);
    else errors.push(String(r.reason?.message || r.reason));
  }
  // اگر کمتر از ۱۰ کانفیگ ساخته شد، فایل قبلی می‌ماند؛ وگرنه خروجی تازه ذخیره می‌شود.
  if (lines.length < 10) {
    throw new Error(
      `فقط ${lines.length} از ${jobs.length} کانفیگ ساخته شد. خطاها: ${errors.join(" | ")}`,
    );
  }
  return {
    content: lines.join("\n") + "\n",
    count: lines.length,
    servers: servers.map((s) => s.hostname),
    username: credentials.username,
    password: credentials.password,
    errors,
  };
}

// ذخیره در گیت‌هاب؛ فقط وقتی محتوا عوض شده باشد کامیت می‌زند.
export async function pushToGitHub(env, content) {
  const { GITHUB_TOKEN, GITHUB_OWNER, GITHUB_REPO } = env;
  const path = env.GITHUB_PATH || "sub.txt";
  const branch = env.GITHUB_BRANCH || "main";
  if (!GITHUB_TOKEN || !GITHUB_OWNER || !GITHUB_REPO) {
    return { pushed: false, reason: "تنظیمات گیت‌هاب کامل نیست" };
  }
  const api =
    `https://api.github.com/repos/${GITHUB_OWNER}/${GITHUB_REPO}` +
    `/contents/${path.split("/").map(encodeURIComponent).join("/")}`;
  const headers = {
    authorization: `Bearer ${GITHUB_TOKEN}`,
    accept: "application/vnd.github+json",
    "user-agent": "vpnbook-worker",
    "x-github-api-version": "2022-11-28",
  };

  let sha;
  const get = await fetch(`${api}?ref=${encodeURIComponent(branch)}`, { headers });
  if (get.ok) {
    const j = await get.json();
    sha = j.sha;
    const current = atob((j.content || "").replace(/\n/g, ""));
    // مقایسه بایت‌به‌بایت با محتوای تازه (محتوا فقط اسکی است)
    if (current === content) return { pushed: false, reason: "تغییری نبود" };
  } else if (get.status !== 404) {
    throw new Error(`خواندن فایل گیت‌هاب نشد: ${get.status}`);
  }

  const put = await fetch(api, {
    method: "PUT",
    headers: { ...headers, "content-type": "application/json" },
    body: JSON.stringify({
      message: "به‌روزرسانی خودکار کانفیگ‌های VPNBook",
      content: toBase64(content),
      branch,
      ...(sha ? { sha } : {}),
    }),
  });
  if (!put.ok) {
    throw new Error(`نوشتن در گیت‌هاب نشد: ${put.status} ${await put.text()}`);
  }
  return { pushed: true, reason: "در گیت‌هاب ذخیره شد" };
}
