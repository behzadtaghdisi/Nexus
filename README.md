# ⚡ Nexus Tunnel v5.2.0 — Next-Gen Mux-Free Anti-DPI Reverse Tunnel Ecosystem

معماری نسل ۵ (**v5.2.0**) با **حذف کامل `smux`**، ۳ پروتکل مدرن و مکمل (بدون تکرار و بدون Double-Muxing)، احراز هویت دوطرفه EKM، `SessionID` کاملاً تصادفی، فیلور سطح-لاین، اسکنر SNIهای زیرخاکی/ساب‌نت و کنترل واقعی Bufferbloat با `CAKE bandwidth`.

## ✨ تحول کلیدی نسخه v5.2.0
- **اکوسیستم ۳پروتکله مدرن و بدون `smux`:**
  1. **`reality-direct` (اصلی):** استخر از پیش آماده‌شده ۱-به-۱ (`10–32` کانکشن uTLS 1.3) + تکه‌تکه‌کردن دقیق نام دامنه SNI + **پدینگ الگوریتمی AnyTLS روی ۶ پکت اول** (ضد TLS-in-TLS) + **Half-Close واقعی دوطرفه (`CloseWrite`)** + چرخش Hitless فقط روی کانکشن‌های بیکار (صفر قطع روی SSH/OpenVPN!).
  2. **`xhttp-h2` (پشتیبان HTTP/2 بومی):** استخر `3–8` اتصال مستقل HTTP/2 + استریم‌های بومی 0-RTT (بدون `smux` روی HTTP/2!) + پروب و حذف مستقل هر اتصال H2 خراب + صفر نشت اتصال TCP.
  3. **`quic-v2` (اختیاری):** رمزنگاری سخت‌افزاری **AES-128-GCM** (کلید مشتق‌شده با HKDF) + آدرس مجازی ثابت برای Port Hopping + Self-Heal خودکار.
- **سخت‌سازی کامل امنیتی و ضد-DPI (برطرف‌شدن تمام P0/P1های بازبینی امنیتی):**
  - **احراز هویت دوطرفه EKM (`ClientProof` + `ServerProof`):** غیرممکن شدن جعل هویت Core حتی در صورت شنود و دزدیدن توکن `ClientHello`.
  - **ماسک‌کردن Timestamp در `SessionID` + جداسازی کلید با HKDF-SHA256:** حذف کامل بایت ثابت `0x6B` از شروع `ClientHello.SessionID`.
  - **`Stealth Gate` مقاوم:** بافر ۴ کیلوبایتی برای `ClientHello`های پست‌کوانتوم (ML-KEM)، محدودیت per-IP، فالبک REALITY چند-SNI و زنجیره گواهی هم‌سایز با سایت واقعی.
- **پایداری و پینگ پایین واقعی زیر بار:**
  - **Ack منفی (`AckTargetRefused`/`Timeout`/`Busy`)** برای جلوگیری از فیلور کاذب روی پورت‌های بسته.
  - **صف ۶۴بسته‌ای Head-Drop برای UDP** + **سوکت UDP پایدار روی Core** (حفظ پورت مبدأ OpenVPN/WireGuard حتی پس از Failover!).
  - **شکل‌دهی واقعی `CAKE bandwidth <X>mbit noecn`** در گزینه `[10]` برای حذف Bufferbloat روتر ISP.

## 🚀 نصب و پوش به GitHub
```bash
rm -rf nexus-tunnel
unzip -o nexus-tunnel-v5.2.0.zip
cd nexus-tunnel
chmod +x scripts/push-to-github.sh
./scripts/push-to-github.sh
```

## 🇮🇷 نصب تک‌خطی روی سرورهای ایران و خارج (مقاوم در برابر ریست گیت‌هاب)
اگر روی سرور ایران دسترسی مستقیم به `github.com` دچار خطای `gnutls_handshake` شد، دستور زیر به‌صورت خودکار از میرورهای جایگزین اسکریپت و سورس را دریافت می‌کند:
```bash
bash <(curl -fsSL --http1.1 --connect-timeout 8 https://raw.githubusercontent.com/behzadtaghdisi/Nexus/main/scripts/nexus.sh || curl -fsSL --http1.1 https://ghfast.top/https://raw.githubusercontent.com/behzadtaghdisi/Nexus/main/scripts/nexus.sh || curl -fsSL --http1.1 https://cdn.jsdelivr.net/gh/behzadtaghdisi/Nexus@main/scripts/nexus.sh)
```
