# Defensive Log Analyzer | تحلیل‌گر دفاعی لاگ

A dependency-free Python command-line tool for summarizing local Apache/Nginx access logs. It reports HTTP status codes and classes, top clients and request paths, request methods, and repeated 401/403 responses for human review.

ابزار خط فرمان Python و بدون وابستگی جانبی برای خلاصه‌کردن محلی لاگ‌های دسترسی Apache/Nginx. کدها و گروه‌های وضعیت HTTP، IPهای پرتکرار، مسیرهای درخواست، روش‌های HTTP و تکرار پاسخ‌های 401/403 را برای بررسی انسانی گزارش می‌کند.

> **Defensive use | استفادهٔ دفاعی:** Analyze logs you own or are authorized to review. Logs may contain personal or operational data. Keep them local, protect them, and use the anonymized sample for practice.
>
> فقط لاگ‌هایی را بررسی کن که متعلق به خودت هستند یا مجوز بررسی‌شان را داری. لاگ‌ها ممکن است اطلاعات شخصی یا عملیاتی داشته باشند؛ آن‌ها را محلی و محافظت‌شده نگه دار و برای تمرین از نمونهٔ ناشناس استفاده کن.

## Requirements | پیش‌نیازها

- Python 3.10 or newer | Python نسخهٔ 3.10 یا جدیدتر
- No third-party packages | بدون بستهٔ جانبی

## Run | اجرا

Analyze the included example:

```bash
python log_analyzer.py sample-access.log --threshold 3
```

Analyze an authorized local log and include JSON output:

```bash
python log_analyzer.py /path/to/access.log --threshold 5 --top 10 --format json
```

`--threshold` sets how many HTTP 401/403 responses from one IP trigger a review flag. `--top` controls the maximum number of clients, paths, and methods in each ranking. `--format` accepts `text` or `json`.

`--threshold` تعداد پاسخ‌های 401/403 لازم از یک IP را برای نمایش هشدار تعیین می‌کند. `--top` بیشترین تعداد IP، مسیر و روش HTTP در هر فهرست را مشخص می‌کند. `--format` یکی از `text` یا `json` است.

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
HTTP status classes:
  2xx: 1
  3xx: 0
  4xx: 4
  5xx: 0
Top clients:
  192.0.2.10: 3
Top request paths:
  /login: 3
Request methods:
  GET: 2
  POST: 3
Sources with at least 3 HTTP 401/403 responses:
  192.0.2.10: 3
Repeated failures are a review signal, not proof of malicious activity.
```

The sample uses documentation-only IP addresses. | نمونه از IPهای رزروشده برای مستندسازی استفاده می‌کند.

## Tests | آزمون‌ها

```bash
python -m unittest -v
```

GitHub Actions runs the tests on Python 3.10–3.13 for pushes and pull requests. | GitHub Actions آزمون‌ها را برای Python 3.10 تا 3.13 در Push و Pull Request اجرا می‌کند.

## What it does and does not do | قابلیت‌ها و محدودیت‌ها

The analyzer parses Common/Combined Log Format records. It summarizes response codes, request methods, paths, client IP counts, and repeated authentication failures. Query strings are removed from the ranked path list to reduce accidental disclosure of tokens or personal values. Malformed request targets are counted as unrecognized lines instead of stopping the report.

تحلیل‌گر رکوردهای قالب Common/Combined را می‌خواند و کد پاسخ، روش HTTP، مسیر، تعداد درخواست هر IP و خطاهای تکراری احراز هویت را خلاصه می‌کند. رشتهٔ query از فهرست مسیرها حذف می‌شود تا احتمال نمایش ناخواستهٔ token یا دادهٔ شخصی کمتر شود. هدف‌های درخواستِ نامعتبر به‌عنوان خط ناشناخته شمرده می‌شوند و باعث توقف گزارش نمی‌شوند.

It does not connect to hosts, block traffic, identify a person, or prove that an attack occurred. Legitimate users can receive 401/403 responses, so findings need context and human review. The tool reads the input file locally and does not upload it.

این ابزار به میزبان‌ها وصل نمی‌شود، ترافیک را مسدود نمی‌کند، شخصی را شناسایی نمی‌کند و وقوع حمله را ثابت نمی‌کند. کاربران عادی هم ممکن است پاسخ 401/403 بگیرند؛ پس نتیجه به زمینه و بررسی انسانی نیاز دارد. فایل ورودی محلی خوانده می‌شود و جایی بارگذاری نمی‌شود.

## Learning goals | هدف‌های یادگیری

This project practices regular expressions, file handling, data aggregation, command-line interfaces, deterministic reports, privacy-aware output, and tests with Python's standard library.

این پروژه تمرینی برای عبارت‌های منظم، کار با فایل، تجمیع داده، رابط خط فرمان، گزارش قابل‌تکرار، خروجیِ با ملاحظهٔ حریم خصوصی و آزمون با کتابخانهٔ استاندارد Python است.
