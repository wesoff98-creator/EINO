# تقرير اختبار اختراق: acme

اتكتب: 2026-12-01 12:00:00 +00:00

EINO 0.1.0 (بناء 2026-12-01)

## 1. الملخص التنفيذي

- نتائج مؤكدة: **1**
- نتائج محتملة (likely): **1**
- ملاحظات مشاهدة (observed) أو غير متحققة: **0**
- الإجمالي: **2**

أعلى المخاطر:

1. **stored cross-site scripting in comment** (HIGH، confirmed) على shop.acme.example: الماركر اللي اتحفظ من session كتب، رجع خام في صفحة تانية اتقرت من session تاني مرتين، والصفحة دي مكانش فيها الماركر قبل الكتابة. الكتابة اللي عملناها اتسمّت في السجل بالكائن اللي اتغير.
2. **open redirect in next** (MEDIUM، likely) على shop.acme.example: الـ parameter next هو اللي بيحدد الـ Location، والسيرفر رد (HTTP 302) ووجّه المتصفح لـ https://eino-canary.example/abc، وده اتكرر مرتين، والطلب اللي بالقيمة الأصلية مكانش بيروح هناك. ده معناه إن أي حد يقدر يخلي اللينك بتاع الموقع يودّي على موقع تاني.

## 2. جدول مرتب

| # | الشدة | الثقة | التارجت | العنوان | المصدر |
|---|---|---|---|---|---|
| 1 | HIGH | confirmed | shop.acme.example | stored cross-site scripting in comment | proof.storedxss |
| 2 | MEDIUM | likely | shop.acme.example | open redirect in next | proof.redirect |

## 3. النتائج المؤكدة

### F-1111 — stored cross-site scripting in comment

- الشدة: **HIGH**، الثقة: **confirmed**
- التارجت: shop.acme.example
- matched_at: http://shop.acme.example/post?comment=
- الفئة: `proof.storedxss`
- اتشاف: 2026-12-01 10:00:00 +00:00

**الدليل:**

```
POST http://shop.acme.example/post
HTTP 200
your comments: <eino1> shown raw
```

**الطلب اللي اتقارن بيه:** `GET http://shop.acme.example/profile`

**الأثر اللي اتشاف:** الماركر اللي اتحفظ من session كتب، رجع خام في صفحة تانية اتقرت من session تاني مرتين، والصفحة دي مكانش فيها الماركر قبل الكتابة. الكتابة اللي عملناها اتسمّت في السجل بالكائن اللي اتغير.

**إعادة التشغيل:**

```
curl -sSi -d 'comment=<eino1>' http://shop.acme.example/post
```

**CWE:** CWE-79 — Improper Neutralization of Input During Web Page Generation (Cross-site Scripting)

**الإصلاح المقترح:** اهرب كل قيمة بتتكتب في الصفحة حسب مكانها: HTML escape للنص، وattribute escape للـ attributes، ومتحطش مدخلات المستخدم جوه <script>. الأفضل تستخدم templating engine بيهرب لوحده، وزوّد Content-Security-Policy تمنع الـ inline script كخط دفاع تاني.

**مراجع:**

- https://cwe.mitre.org/data/definitions/79.html

## 4. نتائج غير مؤكدة (منفصلة عن المؤكدة، ومتقريش معاها)

### F-2222 — open redirect in next

- الشدة: **MEDIUM**، الثقة: **likely**
- التارجت: shop.acme.example
- matched_at: http://shop.acme.example/go?next=
- الفئة: `proof.redirect`
- اتشاف: 2026-12-01 10:05:00 +00:00

**الدليل:**

```
GET http://shop.acme.example/go?next=https%3A%2F%2Feino-canary.example%2Fabc
HTTP 302
Location: https://eino-canary.example/abc
```

**الطلب اللي اتقارن بيه:** `GET http://shop.acme.example/go?next=%2Fhome`

**الأثر اللي اتشاف:** الـ parameter next هو اللي بيحدد الـ Location، والسيرفر رد (HTTP 302) ووجّه المتصفح لـ https://eino-canary.example/abc، وده اتكرر مرتين، والطلب اللي بالقيمة الأصلية مكانش بيروح هناك. ده معناه إن أي حد يقدر يخلي اللينك بتاع الموقع يودّي على موقع تاني.

**CWE:** CWE-601 — URL Redirection to Untrusted Site (Open Redirect)

**الإصلاح المقترح:** اقبل redirect بس لقيم من قائمة مسموحة أو مسارات نسبية جوه نفس الموقع، وارفض أي قيمة فيها scheme أو // أو host تاني، وقارن الـ host بعد الـ parsing.

**مراجع:**

- https://cwe.mitre.org/data/definitions/601.html

## 5. إيه اللي اتعمل فعلاً

التقرير ده مبني على اختبار اتشغّل فعلاً على النطاق المصرّح، والأرقام اللي فوق من سجل التشغيل مش من كلام.

- الفئات اللي اشتغلت: proof.storedxss
- كل نتيجة في التقرير معاها الطلب اللي اتبعت، والطلب اللي اتقارن بيه، والأثر اللي اتشاف. النتيجة اللي مفيهاش التلاتة مش مؤكدة، ومكتوبة في القسم 4 مش هنا.
- فئتين مرفوضتين في الكود ومفيش تصريح بيفتحهم: الإغراق (proof.dos) والتخريب (proof.destroy). أي محاولة ليهم بترجع الرفض المكتوب، ومش بتنفّذ حاجة.
- الشغل كله كان جوه النطاق المصرّح، وهاش النطاق 7fba9274f8d0.
- أوامر التشغيل والرفض كلها في ملحق التشغيل: 5 سجل في السلسلة، وآخر هاش —. الملحق بيوري أوامر الأدوات بس؛ طلبات البروف كل واحد ليه سجل لوحده في نفس السلسلة.

## 6. ملحق التشغيل

| seq | الأمر | التارجت | اتشغّل | exit | النتيجة |
|---|---|---|---|---|---|
| 1 | sec_proof proof.storedxss http://shop.acme.example/post | shop.acme.example | 2026-12-01 10:00:00 +00:00 | 0 | proof.storedxss confirmed: the marker came back unescaped |

## 7. الرفض وأسبابه

- seq 3، 2026-12-01 10:01:00 +00:00، 10.0.0.9: out_of_scope: 10.0.0.9 is not in the scope file

## 8. النطاق والتصريح

- الـ engagement: acme
- التارجتس: shop.acme.example
- التقنيات المسموحة: web
- فئات البروف المفتوحة: proof.storedxss
- النافذة: 2026-12-01 00:00:00 +00:00 إلى 2026-12-31 00:00:00 +00:00
- هاش النطاق: `7fba9274f8d05a79957bf5655676184c5e4ff0d73d6ff54276e06e4f672e8f6b`
- التصريح: Ahmed، طريقة التصريح typed، بتاريخ 2026-12-01 08:00:00 +00:00
- هاش التصريح (HMAC): `abababababababababababababababababababababababababababababababab`
- سجل التصريح: رقم 1 في `authorization.jsonl`
- أكّد النطاق: Ahmed بتاريخ 2026-12-01 09:00:00 +00:00

السجل ده بيثبت إن النطاق والتصريح ما اتعدلوش بعد ما اتكتبوا، ومش بيثبت لحد تالت إن شخص وقّعهم، لأن المفتاح اللي بيحسب الهاش محفوظ جنب السجل في نفس المجلد.

## 9. التغطية: إيه اللي اتفحص وإيه اللي لأ

اتجربت 1 من 1 فئة مفتوحة على 1 تارجت: 1 زوج (تارجت × فئة) اتنفذ فعلاً، و0 زوج لسه من غير اختبار، والسبب مكتوب مع كل واحد.

التشغيلات: **1** مشمولة بنطاق متوقّع ومُصرَّح، و**0** تشغيل محلي (تارجت محلي، من غير نطاق موقّع).

### shop.acme.example — 1 تشغيل، 0 طلب، مفيش discovery

| الفئة | الحالة | الأرقام |
|---|---|---|
| proof.storedxss | لقيت | طلبات 0 · باراميترات — · نتائج 1 |

### اللي لسه من غير اختبار، والسبب

- 10.0.0.9 — الحارس رفض التارجت نفسه: out_of_scope: 10.0.0.9 is not in the scope file
- فئات مقفولة في النطاق (22)، ومفيش أي فحص عليها: proof.echo, proof.differential, proof.enum, proof.time, proof.ssti, proof.redirect, proof.cors, proof.cmdi, proof.authz, proof.bola, proof.headers, proof.graphql, proof.upload, proof.oob, proof.traversal, proof.ssrf, proof.xxe, proof.massassign, proof.shell, proof.persistence, proof.credential, proof.dump. ده قرار نطاق مش نتيجة فحص.
- مرفوضة في الكود، ومفيش تصريح بيفتحها: proof.dos, proof.destroy.


## 10. الحدود

- فحص connect مش SYN: على Termux من غير root مفيش raw sockets، فبعض المنافذ المفلترة بتظهر مقفولة.
- مفيش شغل على طبقة الشبكة أو ARP: الأداة بتشتغل على HTTP/HTTPS بس.
- أي مسار اتغطّى بأداة واحدة بس (scanner أو proof) ومحدش أكّده تاني، متعامل معاه على إنه احتمال مش يقين.
- فيه 1 محاولة اترفضت، وكلها في ملحق الرفض بالسبب: الحارس مش بيسكت عن حاجة.

## 11. تاريخ الموافقات

- 2026-12-01 10:02:00 +00:00  approved plan: test the comment box

## 12. الأدوات وإصداراتها

- nmap nmap 7.94

## 13. إعادة الاختبار

مفيش إعادة اختبار في الـ engagement ده: مفيش ولا نتيجة اتفحصت تاني بعد ما اتسجلت، فالسكشن ده فاضي عن قصد.

## 14. الحملة يوم بيوم

الحملة على 1 يوم: 1 تشغيل، 0 طلب، 2 نتيجة اتسجلت، 0 نتيجة اتشافت تاني، و0 إعادة اختبار.

| اليوم | تشغيل | طلبات | فئات اتجربت | نتائج جديدة | اتشافت تاني | إعادة اختبار |
|---|---|---|---|---|---|---|
| 2026-12-01 | 1 | 0 | 0 | 2 | 0 | 0 |


## 15. ملاحظات المحلّل

مفيش ملاحظات مكتوبة على الـ engagement ده. القسم ده بيتكتب بس لما حد يكتب حاجة بنفسه، مش بيتولد من الأداة.
