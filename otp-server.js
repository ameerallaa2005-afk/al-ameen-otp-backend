/* ============================================================
   server.js — خدمة OTP عبر واتساب لتطبيق "الأمين للتوصيل"
   يستخدم UltraMsg (يحتاج توثيق) لإرسال رسائل واتساب
   docs: https://docs.ultramsg.com/
   ============================================================
   ملاحظة مهمة: الرموز تنخزن بقاعدة بيانات SQLite (ملف على القرص)
   بدل الذاكرة المؤقتة (Map) — لأن بيئة الاستضافة تشغّل السيرفر
   بوضع hot-reload (nodemon) وأي إعادة تشغيل كانت تمسح كل الرموز
   المخزّنة بالذاكرة، فيطلع "رمز التحقق غير صحيح" حتى لو الرمز
   صحيح فعلاً. ملفات .sqlite غير مراقبة من nodemon فما تسبب
   إعادة تشغيل، وتضل الرموز محفوظة بين الطلبات.
   ============================================================ */

require('dotenv').config();
const express = require('express');
const cors = require('cors');
const crypto = require('crypto');
const path = require('path');
const Database = require('better-sqlite3');

const app = express();
app.use(express.json());

const {
  ULTRAMSG_INSTANCE_ID,
  ULTRAMSG_TOKEN,
  OTP_SECRET,
  ALLOWED_ORIGIN,
  PORT = 3000,
} = process.env;

app.use(cors({ origin: ALLOWED_ORIGIN || '*' }));

if (!ULTRAMSG_INSTANCE_ID || !ULTRAMSG_TOKEN) {
  console.warn('⚠️ ULTRAMSG_INSTANCE_ID أو ULTRAMSG_TOKEN غير موجودين في .env — إرسال واتساب راح يفشل');
}
if (!OTP_SECRET) {
  console.warn('⚠️ OTP_SECRET غير موجود في .env — بصمة التحقق للباك-إند الرئيسي ما راح تشتغل صح');
}

/* ------------------------------------------------------------
   بعد نجاح التحقق من الرمز، نصدر "بصمة تحقق" (verifyToken) موقّعة
   برقم الهاتف ووقت انتهاء صلاحية ومفتاح سري مشترك مع الباك-إند
   الرئيسي. هذا يثبت لباك-إند الأمين إن الرقم فعلاً تحقق منه،
   وما يقدر أي طرف يزوّر هذا الإثبات بدون معرفة المفتاح.
   ------------------------------------------------------------ */
const VERIFY_TOKEN_TTL_MS = 10 * 60 * 1000;

function issueVerifyToken(phone) {
  const expiresAt = Date.now() + VERIFY_TOKEN_TTL_MS;
  const sig = crypto
    .createHmac('sha256', OTP_SECRET || '')
    .update(`${phone}:${expiresAt}`)
    .digest('hex');
  return `${expiresAt}.${sig}`;
}

/* ------------------------------------------------------------
   قاعدة بيانات SQLite لتخزين رموز التحقق — تضمن بقاء الرموز
   محفوظة حتى لو السيرفر أعاد التشغيل (hot reload)
   ------------------------------------------------------------ */
const dbPath = path.join(__dirname, 'otp.sqlite');
const db = new Database(dbPath);
db.pragma('journal_mode = WAL');
db.exec(`
  CREATE TABLE IF NOT EXISTS otp_codes (
    phone TEXT PRIMARY KEY,
    code TEXT NOT NULL,
    expires_at INTEGER NOT NULL,
    attempts INTEGER NOT NULL DEFAULT 0,
    last_sent_at INTEGER NOT NULL
  );
`);

const OTP_TTL_MS = 5 * 60 * 1000;       // صلاحية الرمز: 5 دقائق
const RESEND_COOLDOWN_MS = 60 * 1000;   // فترة الانتظار قبل إعادة الإرسال
const MAX_ATTEMPTS = 5;                 // أقصى عدد محاولات تحقق خاطئة

function generateCode() {
  return String(Math.floor(1000 + Math.random() * 9000));
}

function normalizePhone(raw) {
  // يقبل 07XXXXXXXXX أو 9647XXXXXXXXX ويحوله لصيغة دولية يقبلها واتساب
  const digits = String(raw || '').replace(/\D/g, '');
  if (digits.startsWith('964')) return digits;
  if (digits.startsWith('07')) return '964' + digits.slice(1);
  return digits;
}

async function sendWhatsAppMessage(toInternational, body) {
  const url = `https://api.ultramsg.com/${ULTRAMSG_INSTANCE_ID}/messages/chat`;
  const params = new URLSearchParams({
    token: ULTRAMSG_TOKEN,
    to: toInternational,
    body,
  });

  const res = await fetch(url, {
    method: 'POST',
    headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
    body: params.toString(),
  });

  const data = await res.json().catch(() => ({}));
  if (!res.ok || data.sent === 'false' || data.sent === false) {
    throw new Error(data.error || 'تعذر إرسال رسالة واتساب');
  }
  return data;
}

/* ------------------------------------------------------------
   POST /api/otp/send
   body: { phone: '07701234567', name: 'اسم المستخدم' }
   ------------------------------------------------------------ */
app.post('/api/otp/send', async (req, res) => {
  try {
    const { phone, name } = req.body || {};

    if (!/^07\d{9}$/.test(String(phone || ''))) {
      return res.status(400).json({ ok: false, error: 'رقم هاتف عراقي غير صحيح' });
    }

    const existing = db.prepare('SELECT * FROM otp_codes WHERE phone = ?').get(phone);
    if (existing && Date.now() - existing.last_sent_at < RESEND_COOLDOWN_MS) {
      const waitSec = Math.ceil((RESEND_COOLDOWN_MS - (Date.now() - existing.last_sent_at)) / 1000);
      return res.status(429).json({ ok: false, error: `انتظر ${waitSec} ثانية قبل طلب رمز جديد` });
    }

    const code = generateCode();
    const now = Date.now();
    db.prepare(
      `INSERT INTO otp_codes (phone, code, expires_at, attempts, last_sent_at)
       VALUES (?, ?, ?, 0, ?)
       ON CONFLICT(phone) DO UPDATE SET
         code = excluded.code,
         expires_at = excluded.expires_at,
         attempts = 0,
         last_sent_at = excluded.last_sent_at`
    ).run(phone, code, now + OTP_TTL_MS, now);

    const greeting = name ? `مرحباً ${name}` : 'مرحباً';
    const message = `${greeting} 👋\nرمز التحقق الخاص بك لتطبيق الأمين للتوصيل هو: ${code}\nصالح لمدة 5 دقائق.`;

    await sendWhatsAppMessage(normalizePhone(phone), message);

    return res.json({ ok: true, message: 'تم إرسال رمز التحقق عبر واتساب' });
  } catch (err) {
    console.error('send-otp error:', err);
    return res.status(500).json({ ok: false, error: 'تعذر إرسال رمز التحقق عبر واتساب' });
  }
});

/* ------------------------------------------------------------
   POST /api/otp/verify
   body: { phone: '07701234567', code: '1234' }
   ------------------------------------------------------------ */
app.post('/api/otp/verify', (req, res) => {
  const { phone, code } = req.body || {};
  const entry = db.prepare('SELECT * FROM otp_codes WHERE phone = ?').get(phone);

  if (!entry) {
    return res.status(400).json({ ok: false, error: 'لا يوجد رمز تحقق مُرسَل لهذا الرقم' });
  }
  if (Date.now() > entry.expires_at) {
    db.prepare('DELETE FROM otp_codes WHERE phone = ?').run(phone);
    return res.status(400).json({ ok: false, error: 'انتهت صلاحية الرمز، اطلب رمزاً جديداً' });
  }
  if (entry.attempts >= MAX_ATTEMPTS) {
    db.prepare('DELETE FROM otp_codes WHERE phone = ?').run(phone);
    return res.status(429).json({ ok: false, error: 'تجاوزت عدد المحاولات المسموح، اطلب رمزاً جديداً' });
  }

  db.prepare('UPDATE otp_codes SET attempts = attempts + 1 WHERE phone = ?').run(phone);

  if (String(code) !== String(entry.code)) {
    return res.status(400).json({ ok: false, error: 'رمز التحقق غير صحيح' });
  }

  db.prepare('DELETE FROM otp_codes WHERE phone = ?').run(phone); // استخدام لمرة واحدة
  const verifyToken = issueVerifyToken(phone);
  return res.json({ ok: true, message: 'تم التحقق من رقمك بنجاح', verifyToken });
});

app.get('/health', (_req, res) => res.json({ ok: true, status: 'running' }));

app.listen(PORT, () => {
  console.log(`✅ OTP backend يعمل على المنفذ ${PORT}`);
});
