// Create / update platform users (admin & supervisor only).
// Runs on Vercel with two environment variables:
//   SUPABASE_URL               – the project URL
//   SUPABASE_SERVICE_ROLE_KEY  – secret key (never sent to the browser)
import { createClient } from "@supabase/supabase-js";

const ROLES = ["admin", "supervisor", "engineer"];
const json = (res, code, body) => res.status(code).json(body);

export default async function handler(req, res) {
  if (req.method !== "POST") return json(res, 405, { error: "Method not allowed" });
  const url = process.env.SUPABASE_URL, key = process.env.SUPABASE_SERVICE_ROLE_KEY;
  if (!url || !key) return json(res, 500, { error: "إعدادات الخادم غير مكتملة (SUPABASE_URL / SUPABASE_SERVICE_ROLE_KEY)" });
  const admin = createClient(url, key, { auth: { persistSession: false, autoRefreshToken: false } });

  // who is calling?
  const token = (req.headers.authorization || "").replace(/^Bearer\s+/i, "");
  if (!token) return json(res, 401, { error: "يرجى تسجيل الدخول" });
  const { data: who, error: whoErr } = await admin.auth.getUser(token);
  if (whoErr || !who?.user) return json(res, 401, { error: "انتهت الجلسة، يرجى تسجيل الدخول مرة أخرى" });
  const { data: me } = await admin.from("profiles").select("id, role, active").eq("id", who.user.id).single();
  if (!me || !me.active || !["admin", "supervisor"].includes(me.role)) return json(res, 403, { error: "ليس لديك صلاحية لإدارة المستخدمين" });

  const b = typeof req.body === "string" ? JSON.parse(req.body || "{}") : (req.body || {});
  const name = String(b.name || "").trim();
  const email = String(b.email || "").trim().toLowerCase();
  const password = b.password ? String(b.password) : "";
  const role = String(b.role || "engineer");
  const center_id = role === "engineer" ? (b.center_id || null) : null;
  const active = b.active !== false;

  if (!name || !/^\S+@\S+\.\S+$/.test(email)) return json(res, 400, { error: "يرجى كتابة الاسم وبريد إلكتروني صحيح" });
  if (!ROLES.includes(role)) return json(res, 400, { error: "دور غير صحيح" });
  if (role === "engineer" && !center_id) return json(res, 400, { error: "يرجى اختيار المركز" });
  if (password && password.length < 6) return json(res, 400, { error: "يجب ألا تقل كلمة المرور عن 6 أحرف" });
  if (me.role === "supervisor" && role !== "engineer") return json(res, 403, { error: "يمكن للمشرف إضافة المهندسين فقط" });

  try {
    if (b.action === "create") {
      if (!password) return json(res, 400, { error: "يرجى كتابة كلمة المرور" });
      const { data, error } = await admin.auth.admin.createUser({ email, password, email_confirm: true });
      if (error) return json(res, 400, { error: /already|registered|exists/i.test(error.message) ? "هذا البريد الإلكتروني مستخدم بالفعل" : error.message });
      const { error: pErr } = await admin.from("profiles").update({ name, email, role, center_id, active }).eq("id", data.user.id);
      if (pErr) return json(res, 400, { error: pErr.message });
      return json(res, 200, { id: data.user.id });
    }

    if (b.action === "update") {
      const id = String(b.id || "");
      const { data: target } = await admin.from("profiles").select("id, role").eq("id", id).single();
      if (!target) return json(res, 404, { error: "المستخدم غير موجود" });
      if (me.role === "supervisor" && target.role !== "engineer") return json(res, 403, { error: "يمكن للمشرف تعديل المهندسين فقط" });
      if (id === me.id && (role !== me.role || !active)) return json(res, 400, { error: "لا يمكنك إيقاف حسابك أو تغيير دوره" });
      const authPatch = { email, ban_duration: active ? "none" : "876000h" };
      if (password) authPatch.password = password;
      const { error } = await admin.auth.admin.updateUserById(id, authPatch);
      if (error) return json(res, 400, { error: /already|registered|exists/i.test(error.message) ? "هذا البريد الإلكتروني مستخدم بالفعل" : error.message });
      const { error: pErr } = await admin.from("profiles").update({ name, email, role, center_id, active }).eq("id", id);
      if (pErr) return json(res, 400, { error: pErr.message });
      return json(res, 200, { id });
    }
    return json(res, 400, { error: "إجراء غير معروف" });
  } catch (e) {
    return json(res, 500, { error: e.message || "خطأ في الخادم" });
  }
}
