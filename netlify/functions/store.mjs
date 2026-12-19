import { getStore } from "@netlify/blobs";
import { createHash } from "node:crypto";

// /api/store  -> قراءة ونشر بيانات المتجر
// /media/<id> -> عرض الصور والفيديوهات المرفوعة
export const config = { path: ["/api/store", "/media/*"] };

const PART = 1048576; // 1MB لكل جزء
const MAX_PARTS = 16; // أقصى حجم للملف 16MB
const MAX_RESPONSE = 4 * PART; // أقصى حجم لرد واحد
const DEFAULT_SHA = "e325726c7eea009f75b25976e930908bc7d019712eb19ee7bcd4fd3dcfdacfdb"; // بصمة كلمة السر (تُستبدل بالمتغير ADMIN_PASSWORD إن وُجد)

function norm(s) {
  return String(s)
    .replace(/[\u064B-\u0652\u0640]/g, "")
    .replace(/[أإآ]/g, "ا")
    .replace(/ى/g, "ي")
    .replace(/ة/g, "ه")
    .replace(/ا/g, "")
    .replace(/\s+/g, "")
    .toLowerCase();
}
const sha = (s) => createHash("sha256").update(s).digest("hex");
function authed(req) {
  let pw = "";
  try {
    pw = decodeURIComponent(req.headers.get("x-admin-pw") || "");
  } catch {
    return false;
  }
  if (!pw.trim()) return false;
  const env = process.env.ADMIN_PASSWORD;
  if (env && env.trim()) return pw.trim() === env.trim();
  return sha(norm(pw)) === DEFAULT_SHA;
}
async function deny() {
  await new Promise((r) => setTimeout(r, 700));
  return json({ error: "unauthorized" }, 401);
}
function json(obj, status = 200) {
  return new Response(JSON.stringify(obj), {
    status,
    headers: { "content-type": "application/json; charset=utf-8", "cache-control": "no-store" },
  });
}
const validId = (id) => /^[a-z0-9]{6,40}$/.test(id || "");

export default async (req) => {
  const url = new URL(req.url);
  const store = getStore({ name: "cc-store", consistency: "strong" });

  if (url.pathname.startsWith("/media/")) return serveMedia(req, url, store);

  if (req.method === "GET") {
    const d = await store.get("data", { type: "text" });
    if (!d) return json({}, 404);
    return new Response(d, {
      headers: { "content-type": "application/json; charset=utf-8", "cache-control": "no-store" },
    });
  }

  if (req.method !== "POST") return json({ error: "method" }, 405);
  if (!authed(req)) return deny();

  const a = url.searchParams.get("a") || "save";

  if (a === "auth") return json({ ok: true });

  if (a === "part") {
    const id = url.searchParams.get("id");
    const n = parseInt(url.searchParams.get("n"), 10);
    if (!validId(id) || !(n >= 0 && n < MAX_PARTS)) return json({ error: "bad" }, 400);
    const buf = await req.arrayBuffer();
    if (buf.byteLength === 0 || buf.byteLength > PART) return json({ error: "size" }, 400);
    await store.set(`m/${id}/${n}`, buf);
    return json({ ok: true });
  }

  if (a === "done") {
    const id = url.searchParams.get("id");
    let m;
    try {
      m = await req.json();
    } catch {
      return json({ error: "bad" }, 400);
    }
    const size = Number(m.size),
      parts = Number(m.parts);
    const okType = /^(image|video)\/[\w.+-]+$/.test(String(m.type));
    if (
      !validId(id) || !okType ||
      !Number.isInteger(parts) || parts < 1 || parts > MAX_PARTS ||
      !(size > (parts - 1) * PART && size <= parts * PART)
    )
      return json({ error: "bad" }, 400);
    await store.setJSON(`meta/${id}`, { size, parts, type: String(m.type) });
    return json({ ok: true });
  }

  if (a === "save") {
    const text = await req.text();
    if (text.length > 5 * PART) return json({ error: "too large" }, 413);
    let d;
    try {
      d = JSON.parse(text);
    } catch {
      return json({ error: "bad" }, 400);
    }
    if (!d || !Array.isArray(d.P) || !Array.isArray(d.C) || typeof d.S !== "object" || !Array.isArray(d.O))
      return json({ error: "bad" }, 400);
    if (text.includes('"data:') || text.includes('"blob:'))
      return json({ error: "unuploaded media" }, 400);
    const out = { ver: Date.now(), C: d.C, P: d.P, S: d.S, O: d.O };
    await store.set("data", JSON.stringify(out));
    return json({ ok: true, ver: out.ver });
  }

  return json({ error: "unknown" }, 400);
};

async function serveMedia(req, url, store) {
  const id = url.pathname.split("/")[2] || "";
  if (!validId(id)) return new Response("Not found", { status: 404 });
  const meta = await store.get(`meta/${id}`, { type: "json" });
  if (!meta) return new Response("Not found", { status: 404 });

  const total = meta.size;
  let start = 0,
    end = total - 1,
    partial = false;

  const rg = req.headers.get("range");
  if (rg) {
    const m = /^bytes=(\d*)-(\d*)$/.exec(rg.trim());
    if (m && (m[1] !== "" || m[2] !== "")) {
      if (m[1] === "") {
        start = Math.max(0, total - parseInt(m[2], 10));
      } else {
        start = parseInt(m[1], 10);
        if (m[2] !== "") end = Math.min(parseInt(m[2], 10), total - 1);
      }
      partial = true;
      if (isNaN(start) || start >= total || start > end)
        return new Response(null, { status: 416, headers: { "content-range": `bytes */${total}` } });
    }
  }
  if (end - start + 1 > MAX_RESPONSE) {
    end = start + MAX_RESPONSE - 1;
    partial = true;
  }

  const first = Math.floor(start / PART),
    last = Math.floor(end / PART);
  const bufs = await Promise.all(
    Array.from({ length: last - first + 1 }, (_, i) =>
      store.get(`m/${id}/${first + i}`, { type: "arrayBuffer" })
    )
  );
  if (bufs.some((b) => !b)) return new Response("Missing data", { status: 404 });

  const out = new Uint8Array(end - start + 1);
  let off = 0;
  bufs.forEach((b, i) => {
    const partStart = (first + i) * PART;
    const s = Math.max(start, partStart) - partStart;
    const e = Math.min(end, partStart + b.byteLength - 1) - partStart;
    const chunk = new Uint8Array(b, s, e - s + 1);
    out.set(chunk, off);
    off += chunk.length;
  });

  const headers = {
    "content-type": meta.type,
    "accept-ranges": "bytes",
    "content-length": String(out.length),
    "cache-control": "public, max-age=31536000, immutable",
  };
  if (partial) headers["content-range"] = `bytes ${start}-${end}/${total}`;
  return new Response(out, { status: partial ? 206 : 200, headers });
}
