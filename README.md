# IPA Runtime Android

پروژهٔ پژوهشی برای بررسی بسته‌های iOS روی اندروید و توسعهٔ تدریجی اجزای لازم برای یک compatibility runtime.

## وضعیت فعلی — alpha 0.2

این نسخه هنوز **شبیه‌ساز iOS نیست** و برنامه‌های IPA را اجرا نمی‌کند.

قابلیت‌های پیاده‌سازی‌شده:
- انتخاب فایل IPA از حافظهٔ دستگاه
- خواندن ساختار ZIP و مسیر استاندارد `Payload/*.app`
- استخراج اطلاعات اصلی `Info.plist` در قالب XML و binary plist: نام، Bundle ID، نسخه، Build، حداقل نسخهٔ iOS و فایل اجرایی
- شناسایی سربرگ‌های Mach-O و Universal/FAT و گزارش معماری‌های موجود
- ساخت APK آزمایشی با GitHub Actions

محدودیت‌های فعلی:
- برخی انواع کم‌کاربرد یا پیچیدهٔ object در binary plist هنوز پشتیبانی نمی‌شوند و باید با نمونه‌های واقعی آزموده شوند.
- load commandها، زنجیرهٔ وابستگی dylib/framework، dyld، Objective-C runtime و APIهای Foundation/UIKit پیاده‌سازی نشده‌اند.
- هیچ کد اجرایی iOS بارگذاری یا اجرا نمی‌شود؛ بنابراین Instagram و Telegram نسخهٔ iOS در این مرحله قابل اجرا نیستند.

## ساخت

با Android Studio باز کنید یا از Gradle استفاده کنید:

```bash
gradle assembleDebug
```

خروجی: `app/build/outputs/apk/debug/app-debug.apk`

## مسیر توسعه

1. پشتیبانی کامل از binary plist
2. parser امن Mach-O load commands و fat slices
3. تحلیل وابستگی‌ها و نسخهٔ هدف iOS
4. ساخت تست‌هارنس برای نمونه‌های بی‌خطر ARM64
5. بررسی معماری loader و runtime سازگار؛ سپس لایه‌های محدود Foundation و UIKit

هیچ framework اختصاصی اپل یا فایل اجرایی برنامه‌های تجاری در مخزن قرار نگرفته است.
