# Defensive Log Analyzer | تحلیل‌گر دفاعی لاگ

A small, dependency-free Python tool that summarizes local Apache/Nginx access logs. It counts HTTP status codes and highlights client IPs with repeated 401/403 responses for human review.

ابزاری کوچک و بدون وابستگی جانبی با Python که گزارش دسترسی Apache/Nginx را به‌صورت محلی خلاصه می‌کند. تعداد کدهای وضعیت HTTP را می‌شمارد و IPهایی را که چند پاسخ 401/403 گرفته‌اند برای بررسی انسانی نشان می‌دهد.

> **Defensive use | استفادهٔ دفاعی:** Analyze logs you own or are authorized to review. Logs may contain personal or operational data. Keep them local, protect them, and use the anonymized sample for practice.
>
> فقط لاگ‌هایی را بررسی کن که متعلق به خودت هستند یا مجوز بررسی‌شان را داری. لاگ‌ها ممکن است اطلاعات شخصی یا عملیاتی داشته باشند؛ آن‌ها را محلی و محافظت‌شده نگه دار و برای تمرین از نمونهٔ ناشناس استفاده کن.

## Requirements | پیش‌نیازها

- Python 3.10 or newer
- Python نسخهٔ 3.10 یا جدیدتر
- No third-party packages
- بدون بستهٔ جانبی

## Run | اجرا

Analyze the included example:

```bash
python log_analyzer.py sample-access.log --threshold 3
```

Analyze your own authorized log file:

```bash
python log_analyzer.py /path/to/access.log --threshold 5
```

The default threshold is five 401/403 responses per IP. | آستانهٔ پیش‌فرض پنج پاسخ 401/403 برای هر IP است.

## Example output | نمونهٔ خروجی

```text
Lines: 6
Parsed records: 5
Malformed/unrecognized lines: 1
HTTP status counts:
  200: 1
  401: 2
  403: 1
  404: 1

Sources with at least 3 HTTP 401/403 responses:
  192.0.2.10: 3
Repeated failures are a review signal, not proof of malicious activity.
```

The sample uses documentation-only IP addresses. | نمونه از IPهای رزروشده برای مستندسازی استفاده می‌کند.

## Tests | آزمون‌ها

```bash
python -m unittest -v
```

## What it does and does not do | قابلیت‌ها و محدودیت‌ها

The tool parses common Apache/Nginx access-log fields, counts status codes, and lists sources meeting a configurable authentication-failure threshold. It does not contact hosts, block traffic, attribute activity to a person, or prove that an attack occurred. Legitimate users can receive 401/403 responses, so findings need context and human review.

این ابزار فیلدهای رایج لاگ Apache/Nginx را می‌خواند، کدهای وضعیت را می‌شمارد و IPهایی را که از آستانهٔ قابل‌تنظیم خطای احراز هویت عبور کنند فهرست می‌کند. به میزبان‌ها وصل نمی‌شود، ترافیک را مسدود نمی‌کند، فعالیت را به شخصی نسبت نمی‌دهد و وقوع حمله را ثابت نمی‌کند. کاربران عادی هم ممکن است پاسخ 401/403 بگیرند؛ پس نتیجه به زمینه و بررسی انسانی نیاز دارد.

## Learning goals | هدف‌های یادگیری

This project practices regular expressions, file handling, data aggregation, command-line interfaces, and tests with Python's standard library.

این پروژه تمرینی برای عبارت‌های منظم، کار با فایل، تجمیع داده، رابط خط فرمان و آزمون با کتابخانهٔ استاندارد Python است.
