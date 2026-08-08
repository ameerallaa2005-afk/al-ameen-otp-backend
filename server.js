/* ============================================================
   server.js — خدمة OTP عبر واتساب لتطبيق "الأمين للتوصيل"
   يستخدم UltraMsg لإرسال رسائل واتساب (لا يحتاج توثيق Meta Business)
   docs: https://docs.ultramsg.com/
   ============================================================ */

require('dotenv').config();
const express = require('express');
const cors = require('cors');
const crypto = require('crypto');

const app = express();
app.use(express.json());
app.use(cors({ origin: process.env.ALLOWED_ORIGIN || '*' }));

const {
  ULTRAMSG_INSTANCE_ID,
  ULTRAMSG_TOKEN,
  OTP_SECRET,
  PORT = 3000,
} = process.env;

if (!ULTRAMSG_INSTANCE_ID || !ULTRAMSG_TOKEN) {
  console.warn('⚠️  ULTRAMSG_INSTANCE_ID أو ULTRAMSG_TOKEN غير موجودين في .env — الإرسال سيفشل حتى تضيفهم.');
}
if (!OTP_SECRET) {
  console.warn('⚠️  OTP_SECRET غير موجود في .env — لازم يكون نفس القيمة بالضبط بباك-إند الأمين (amin-backend) حتى تقبل التسجيل.');
}

/* ------------------------------------------------------------
   بعد نجاح التحقق من الرمز، نصدر "بصمة تحقق" (verifyToken) مربوطة
   برقم الهاتف ووقت انتهاء صلاحية، وموقّعة بمفتاح سري مشترك (OTP_SECRET)
   مع باك-إند الأمين. هذا يثبت لباك-إند الأمين إن الرقم فعلاً تحقق منه
   عبر واتساب، وما يقدر أي طرف يزوّر هذا الإثبات بدون معرفة المفتاح.
   ------------------------------------------------------------ */
const VERIFY_TOKEN_TTL_MS = 10 * 60 * 1000; // 10 دقائق كافية لإكمال التسجيل

function issueVerifyToken(phone) {
  const expiresAt = Date.now() + VERIFY_TOKEN_TTL_MS;
  const sig = crypto
    .createHmac('sha256', OTP_SECRET || 'dev-secret-change-me')
    .update(`${phone}:${expiresAt}`)
    .digest('hex');
  return `${expiresAt}.${sig}`;
}

/* ------------------------------------------------------------
   تخزين مؤقت في الذاكرة (Map). لبيئة إنتاج حقيقية استبدلها
   بـ Redis أو جدول DB حتى تنجو من إعادة تشغيل السيرفر ودعم
   أكثر من نسخة سيرفر واحدة.
   ------------------------------------------------------------ */
const otpStore = new Map();
// otpStore[phone] = { code, expiresAt, attempts, lastSentAt }

const OTP_TTL_MS = 5 * 60 * 1000;      // صلاحية الرمز: 5 دقائق
const RESEND_COOLDOWN_MS = 60 * 1000;   // فاصل بين كل إرسال وآخر: 60 ثانية
const MAX_ATTEMPTS = 5;                 // محاولات تحقق قبل إبطال الرمز

function generateCode() {
  return String(Math.floor(1000 + Math.random() * 9000)); // 4 أرقام
}

function normalizePhone(raw) {
  // يقبل 07XXXXXXXXX العراقي ويحوله لصيغة دولية 9647XXXXXXXX لواتساب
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
  if (!res.ok || data.sent === 'false' || data.error) {
    throw new Error(data.error || 'فشل إرسال رسالة واتساب');
  }
  return data;
}

/* ------------------------------------------------------------
   POST /api/otp/send
   body: { phone: '07701234567', name: 'أحمد' }
   ------------------------------------------------------------ */
app.post('/api/otp/send', async (req, res) => {
  try {
    const { phone, name } = req.body || {};

    if (!/^07\d{9}$/.test(String(phone || ''))) {
      return res.status(400).json({ ok: false, error: 'رقم هاتف عراقي غير صحيح' });
    }

    const existing = otpStore.get(phone);
    if (existing && Date.now() - existing.lastSentAt < RESEND_COOLDOWN_MS) {
      const waitSec = Math.ceil((RESEND_COOLDOWN_MS - (Date.now() - existing.lastSentAt)) / 1000);
      return res.status(429).json({ ok: false, error: `الرجاء الانتظار ${waitSec} ثانية قبل طلب رمز جديد` });
    }

    const code = generateCode();
    otpStore.set(phone, {
      code,
      expiresAt: Date.now() + OTP_TTL_MS,
      attempts: 0,
      lastSentAt: Date.now(),
    });

    const greeting = name ? `مرحباً ${name} 👋` : 'مرحباً 👋';
    const message = `${greeting}\nرمز التحقق الخاص بك في تطبيق الأمين للتوصيل هو: *${code}*\nصالح لمدة 5 دقائق. لا تشارك هذا الرمز مع أي شخص.`;

    await sendWhatsAppMessage(normalizePhone(phone), message);

    return res.json({ ok: true, message: 'تم إرسال رمز التحقق عبر واتساب' });
  } catch (err) {
    console.error('send-otp error:', err.message);
    return res.status(500).json({ ok: false, error: 'تعذر إرسال رمز التحقق، حاول مرة أخرى' });
  }
});

/* ------------------------------------------------------------
   POST /api/otp/verify
   body: { phone: '07701234567', code: '1234' }
   ------------------------------------------------------------ */
app.post('/api/otp/verify', (req, res) => {
  const { phone, code } = req.body || {};
  const entry = otpStore.get(phone);

  if (!entry) {
    return res.status(400).json({ ok: false, error: 'لا يوجد رمز تحقق مُرسَل لهذا الرقم، اطلب رمزاً جديداً' });
  }
  if (Date.now() > entry.expiresAt) {
    otpStore.delete(phone);
    return res.status(400).json({ ok: false, error: 'انتهت صلاحية الرمز، اطلب رمزاً جديداً' });
  }
  if (entry.attempts >= MAX_ATTEMPTS) {
    otpStore.delete(phone);
    return res.status(429).json({ ok: false, error: 'تجاوزت عدد المحاولات المسموح، اطلب رمزاً جديداً' });
  }

  entry.attempts += 1;

  if (code !== entry.code) {
    return res.status(400).json({ ok: false, error: 'رمز التحقق غير صحيح' });
  }

  otpStore.delete(phone); // الرمز يُستهلك بعد نجاح التحقق (استخدام لمرة واحدة)
  const verifyToken = issueVerifyToken(phone);
  return res.json({ ok: true, message: 'تم التحقق من الرقم بنجاح', verifyToken });
});

app.get('/health', (_req, res) => res.json({ ok: true }));

app.listen(PORT, () => {
  console.log(`✅ OTP backend يعمل على المنفذ ${PORT}`);
});
