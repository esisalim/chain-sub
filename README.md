# ربات ساب چین (GitHub Actions + Cloudflare Worker)

مستقل از Muse و از PC کاربر کار می‌کند:

1. **GitHub Actions** هر ۱۵ دقیقه (`7,22,37,52`) لیست Reality سایت ipspeed.info را می‌گیرد،
   همهٔ exitها را مستقیم با Xray واقعی تست می‌کند (IP خروجی، کشور، تأخیر)،
   از هر کشور بهترین ۲ تا را در `results.json` commit می‌کند.
2. **Cloudflare Worker** (`worker.js`) نتیجه را می‌خواند، هر exit را از پشت کانفیگ
   front کاربر چین می‌کند (`dialerProxy`) و ساب Xray JSON برای v2rayN می‌دهد.
   اسم هر کانفیگ: پرچم + کشور + تأخیر تست.

کانفیگ front هیچ‌وقت وارد گیت‌هاب نمی‌شود؛ فقط secret داخل Worker است.
ریپو باید **public** باشد تا دقیقه‌های Actions رایگان و نامحدود باشند؛
داخلش فقط کد تست و کانفیگ‌های عمومی ipspeed است.

## دیپلوی

### گیت‌هاب
- یک ریپوی public بساز و محتوای این پوشه را با همان ساختار push کن
  (پوشهٔ `.github` هم باید برود).
- در تب Actions، workflow به نام `test-exits` را یک بار دستی اجرا کن
  (Run workflow). لاگ باید `parsed_unique` و `healthy` را نشان بدهد و
  `results.json` با کشورها پر شود. اگر ipspeed از IP گیت‌هاب چلنج داد،
  اجرا با خطای واضح fail می‌شود و نتیجهٔ قبلی سر جایش می‌ماند.

### کلادفلر
- یک Worker بساز و کد `worker.js` را دیپلوی کن.
- متغیر `RESULTS_URL` =
  `https://raw.githubusercontent.com/USER/REPO/main/results.json`
- سکرت `FRONT_LINK` = کانفیگ vless سالم خودت (فقط secret، نه داخل کد و نه ریپو).
- سکرت `SUB_TOKEN` = یک رشتهٔ تصادفی طولانی (مثلاً خروجی `openssl rand -hex 24`).
- تست: `https://WORKER.workers.dev/health?token=SUB_TOKEN`

### v2rayN
- Subscription Groups ← Add ← آدرس:
  `https://WORKER.workers.dev/sub?token=SUB_TOKEN`
- Update subscription، بعد روی کانفیگ‌ها Real Delay بگیر.
  توجه: تست ربات مستقیم است؛ ممکن است بعضی exitها از پشت چین جواب ندهند.
