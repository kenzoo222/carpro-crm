# CarPro CRM

CRM بسيط لشركة أفلام حماية، شغال على Cloudflare Pages + D1، وبيدخل الموظفين من Cloudflare Access.

## المكونات
- `public/index.html` — الواجهة (عربي RTL، موبايل وكمبيوتر)
- `functions/api/[[path]].js` — الـAPI على Pages Functions
- `schema.sql` — جداول D1
- `wrangler.toml` — إعدادات Pages وربط D1

## التشغيل المحلي
```bash
npm i -D wrangler
npx wrangler d1 execute carpro-crm-db --local --persist-to .wrangler/state --file=schema.sql
npx wrangler pages dev public --d1 DB --persist-to .wrangler/state
```
الـAPI محتاج هيدر `Cf-Access-Authenticated-User-Email` (بيجي من Cloudflare Access في الإنتاج).

## النشر
```bash
npx wrangler d1 create carpro-crm-db           # مرة واحدة، وحط الـid في wrangler.toml
npx wrangler d1 execute carpro-crm-db --remote --file=schema.sql
npx wrangler pages deploy public --project-name carpro-crm
```
بعد النشر، فعّل Cloudflare Access على دومين المشروع، وضيف إيميلات الموظفين في السياسة.

## الصلاحيات
أول واحد يدخل بيبقى `admin` تلقائيًا، والباقي `staff`. جدول `users` فيه الإيميل والاسم والدور.
