// Admin only: wipe one center's week (items, days, submission, approvals, history)
// so it can be filled in again from scratch.
import { createClient } from "@supabase/supabase-js";

const json = (res, code, body) => res.status(code).json(body);

export default async function handler(req, res) {
  if (req.method !== "POST") return json(res, 405, { error: "Method not allowed" });
  const url = process.env.SUPABASE_URL, key = process.env.SUPABASE_SERVICE_ROLE_KEY;
  if (!url || !key) return json(res, 500, { error: "إعدادات الخادم غير مكتملة" });
  const admin = createClient(url, key, { auth: { persistSession: false, autoRefreshToken: false } });

  const token = (req.headers.authorization || "").replace(/^Bearer\s+/i, "");
  const { data: who } = token ? await admin.auth.getUser(token) : { data: null };
  if (!who?.user) return json(res, 401, { error: "يرجى تسجيل الدخول" });
  const { data: me } = await admin.from("profiles").select("role, active").eq("id", who.user.id).single();
  if (!me || !me.active || me.role !== "admin") return json(res, 403, { error: "هذا الإجراء متاح لمدير النظام فقط" });

  const b = typeof req.body === "string" ? JSON.parse(req.body || "{}") : (req.body || {});
  const c = String(b.center_id || ""), ws = String(b.week_start || "");
  if (!c || !/^\d{4}-\d{2}-\d{2}$/.test(ws)) return json(res, 400, { error: "بيانات غير صحيحة" });
  const d = new Date(ws + "T00:00:00Z");
  if (d.getUTCDay() !== 6) return json(res, 400, { error: "بداية الأسبوع يجب أن تكون يوم سبت" });
  const end = new Date(d); end.setUTCDate(end.getUTCDate() + 5);
  const we = end.toISOString().slice(0, 10);

  try {
    for (const [table, q] of [
      ["items", (t) => t.delete().eq("center_id", c).gte("date", ws).lte("date", we)],
      ["days", (t) => t.delete().eq("center_id", c).gte("date", ws).lte("date", we)],
      ["weeks", (t) => t.delete().eq("center_id", c).eq("week_start", ws)],
      ["week_history", (t) => t.delete().eq("center_id", c).eq("week_start", ws)],
    ]) {
      const { error } = await q(admin.from(table));
      if (error) return json(res, 400, { error: error.message });
    }
    return json(res, 200, { ok: true });
  } catch (e) {
    return json(res, 500, { error: e.message || "خطأ في الخادم" });
  }
}
