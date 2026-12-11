package sec

import (
	"fmt"
	"github.com/wesoff98-creator/eino/internal/redact"
	"html"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"
)

// RenderReportHTML is the report as one self-contained page: no external
// stylesheet, no script, no font or image fetched from anywhere. A pentest
// report that calls a CDN announces its own existence, and it has to open on a
// phone with no connection.
//
// Arabic runs right to left; every URL, command, path and code line is isolated
// left to right, because bidi otherwise moves the ?, the & and the trailing
// slash and turns a copyable URL into a wrong one.
func RenderReportHTML(d ReportData) string {
	var b strings.Builder
	w := func(format string, args ...any) { fmt.Fprintf(&b, format, args...) }

	w("<!DOCTYPE html>\n<html lang=\"ar\" dir=\"rtl\">\n<head>\n<meta charset=\"utf-8\">\n")
	w("<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\n")
	w("<title>%s</title>\n", html.EscapeString("تقرير اختبار اختراق: "+orDash(d.Engagement)))
	w("<style>\n%s\n</style>\n</head>\n<body>\n", reportCSS)

	w("<header class=\"head\">\n")
	w("<h1>تقرير اختبار اختراق: %s</h1>\n", html.EscapeString(orDash(d.Engagement)))
	// The timestamp and the version are Latin runs inside an Arabic line: left
	// alone, bidi turns 08:44:39 +02:00 into 02:00+ 08:44:39.
	w("<p class=\"meta\">اتكتب <span class=\"ltr\" dir=\"ltr\">%s</span> · EINO <span class=\"ltr\" dir=\"ltr\">%s</span>",
		html.EscapeString(d.GeneratedAt), html.EscapeString(d.EinoVersion))
	if d.BuildDate != "" {
		w(" · بناء <span class=\"ltr\" dir=\"ltr\">%s</span>", html.EscapeString(d.BuildDate))
	}
	w("</p>\n</header>\n")

	// Table of contents: forty findings is the case this page is for.
	w("<nav class=\"toc\">\n<h2 id=\"toc\">المحتويات</h2>\n<ol>\n")
	for _, s := range []struct{ id, title string }{
		{"s1", "الملخص التنفيذي"}, {"s2", "جدول مرتب"}, {"s3", "النتائج المؤكدة"},
		{"s4", "نتائج غير مؤكدة"}, {"s5", "إيه اللي اتعمل فعلاً"}, {"s6", "ملحق التشغيل"},
		{"s7", "الرفض وأسبابه"}, {"s8", "النطاق والتصريح"}, {"s9", "التغطية"},
		{"s10", "الحدود"}, {"s11", "تاريخ الموافقات"}, {"s12", "الأدوات وإصداراتها"},
		{"s13", "إعادة الاختبار"}, {"s14", "الحملة يوم بيوم"}, {"s15", "ملاحظات المحلّل"},
	} {
		w("<li><a href=\"#%s\">%s</a></li>\n", s.id, html.EscapeString(s.title))
	}
	w("</ol>\n")
	if len(d.Confirmed)+len(d.Unconfirmed) > 0 {
		// The number is written inside the left-to-right run: an Arabic list
		// marker next to a Latin title lands on the wrong side of it.
		w("<h3>النتائج</h3>\n<ul class=\"findings-toc\">\n")
		for i, f := range append(append([]ReportFinding{}, d.Confirmed...), d.Unconfirmed...) {
			// The identifier and the title are one Latin run, isolated, so the
			// list marker stays on the right where an Arabic reader looks for it.
			w("<li><a href=\"#%s\"><span class=\"ltr\" dir=\"ltr\">%d. %s — %s</span></a> <span class=\"sev %s\">%s</span></li>\n",
				html.EscapeString("f-"+f.ID), i+1, html.EscapeString(f.ID), html.EscapeString(f.Title),
				sevClass(f.Severity), html.EscapeString(f.Severity))
		}
		w("</ul>\n")
	}
	w("</nav>\n")

	// 1. Executive summary.
	w("<section id=\"s1\">\n<h2>1. الملخص التنفيذي</h2>\n<ul class=\"counts\">\n")
	w("<li>نتائج مؤكدة: <strong>%d</strong></li>\n", d.Counts["confirmed"])
	w("<li>نتائج محتملة (likely): <strong>%d</strong></li>\n", d.Counts["likely"])
	w("<li>ملاحظات مشاهدة أو غير متحقة: <strong>%d</strong></li>\n", d.Counts["observed"]+d.Counts["unverified"])
	w("<li>الإجمالي: <strong>%d</strong></li>\n</ul>\n", d.Counts["total"])
	if len(d.Confirmed)+len(d.Unconfirmed) == 0 {
		w("<p class=\"empty\">مفيش نتائج في اللي اتفحص. الحاجات اللي اتفحصت واللي اتمنع مكتوبة تحت في التغطية، " +
			"عشان «مفيش نتائج» لوحدها من غير «في إيه» مش نتيجة.</p>\n")
	} else {
		w("<h3>أعلى المخاطر</h3>\n<ol class=\"risks\">\n")
		top := append(append([]ReportFinding{}, d.Confirmed...), d.Unconfirmed...)
		if len(top) > 5 {
			top = top[:5]
		}
		for _, f := range top {
			w("<li><strong>%s</strong> <span class=\"sev %s\">%s</span> <span class=\"conf\">%s</span> — %s</li>\n",
				html.EscapeString(f.Title), sevClass(f.Severity), html.EscapeString(f.Severity),
				html.EscapeString(f.Confidence), isolateURLs(html.EscapeString(f.Observed)))
		}
		w("</ol>\n")
	}
	w("</section>\n")

	// 2. Ranked table.
	w("<section id=\"s2\">\n<h2>2. جدول مرتب</h2>\n")
	if len(d.Confirmed)+len(d.Unconfirmed) == 0 {
		w("<p>مفيش صفوف: مفيش نتائج في اللي اتفحص.</p>\n")
	} else {
		// Six columns do not fit a phone, and squeezing them does not make a
		// layout: the two columns that carry single unbreakable tokens (the
		// target and the class) drop out below 640px and stay where they
		// already are, in the finding body.
		w("<div class=\"tscroll\">\n<table class=\"ranked\">\n<thead><tr><th>#</th><th>الشدة</th><th>الثقة</th>" +
			"<th class=\"c-target\">التارجت</th><th>العنوان</th><th class=\"c-class\">المصدر</th></tr></thead>\n<tbody>\n")
		n := 0
		for _, f := range append(append([]ReportFinding{}, d.Confirmed...), d.Unconfirmed...) {
			n++
			w("<tr><td>%d</td><td><span class=\"sev %s\">%s</span></td><td class=\"ltr tok\" dir=\"ltr\">%s</td>",
				n, sevClass(f.Severity), html.EscapeString(f.Severity), html.EscapeString(f.Confidence))
			w("<td class=\"ltr tok c-target\" dir=\"ltr\">%s</td><td>%s</td><td class=\"ltr tok c-class\" dir=\"ltr\">%s</td></tr>\n",
				html.EscapeString(f.Target), html.EscapeString(f.Title), html.EscapeString(orDash(f.Class)))
		}
		w("</tbody>\n</table>\n</div>\n")
	}
	w("</section>\n")

	// 3 and 4. The two lists, kept apart.
	w("<section id=\"s3\">\n<h2>3. النتائج المؤكدة</h2>\n")
	if len(d.Confirmed) == 0 {
		w("<p>مفيش نتيجة مؤكدة في الـ engagement ده.</p>\n")
	}
	for _, f := range d.Confirmed {
		renderFindingHTML(&b, f)
	}
	w("</section>\n")

	w("<section id=\"s4\">\n<h2>4. نتائج غير مؤكدة (منفصلة عن المؤكدة، ومتقريش معاها)</h2>\n")
	if len(d.Unconfirmed) == 0 {
		w("<p>مفيش.</p>\n")
	}
	for _, f := range d.Unconfirmed {
		renderFindingHTML(&b, f)
	}
	w("</section>\n")

	// 5. What actually happened.
	w("<section id=\"s5\">\n<h2>5. إيه اللي اتعمل فعلاً</h2>\n")
	w("<p>التقرير ده مبني على اختبار اتشغّل فعلاً على النطاق المصرّح، والأرقام اللي فوق من سجل التشغيل مش من كلام.</p>\n<ul>\n")
	if len(d.Coverage.ClassesRun) > 0 {
		w("<li>الفئات اللي اشتغلت: <span class=\"ltr\" dir=\"ltr\">%s</span></li>\n", html.EscapeString(strings.Join(d.Coverage.ClassesRun, ", ")))
	} else {
		w("<li>مفيش فئة بروف اشتغلت في الـ engagement ده.</li>\n")
	}
	w("<li>كل نتيجة في التقرير معاها الطلب اللي اتبعت، والطلب اللي اتقارن بيه، والأثر اللي اتشاف. " +
		"النتيجة اللي مفيهاش التلاتة مش مؤكدة، ومكتوبة في القسم 4 مش هنا.</li>\n")
	w("<li>فئتين مرفوضتين في الكود ومفيش تصريح بيفتحهم: الإغراق <span class=\"ltr\" dir=\"ltr\">proof.dos</span> " +
		"والتخريب <span class=\"ltr\" dir=\"ltr\">proof.destroy</span>. أي محاولة ليهم بترجع الرفض المكتوب، ومش بتنفّذ حاجة.</li>\n")
	w("<li>الشغل كله كان جوه النطاق المصرّح، وهاش النطاق <span class=\"ltr\" dir=\"ltr\">%s</span>.</li>\n", html.EscapeString(orDash(ShortHash(d.Scope.Hash))))
	w("<li>أوامر التشغيل والرفض كلها في ملحق التشغيل: %d سجل في السلسلة، وآخر هاش <span class=\"ltr\" dir=\"ltr\">%s</span>. "+
		"الملحق بيوري أوامر الأدوات بس؛ طلبات البروف كل واحد ليه سجل لوحده في نفس السلسلة.</li>\n",
		d.AuditRecords, html.EscapeString(orDash(ShortHash(d.AuditHead))))
	w("</ul>\n</section>\n")

	// 6. Run appendix.
	w("<section id=\"s6\">\n<h2>6. ملحق التشغيل</h2>\n")
	if len(d.Runs) == 0 {
		w("<p>مفيش أوامر مسجلة.</p>\n")
	} else {
		// The appendix quotes the tool's own line, so it stays verbatim and, on a
		// phone, scrolls sideways instead of being chopped: a command cut in the
		// middle is a command the client cannot check.
		w("<div class=\"tscroll\">\n<table class=\"runs\">\n<thead><tr><th>seq</th><th>الأمر</th><th>التارجت</th><th>اتشغّل</th><th>exit</th><th>النتيجة</th></tr></thead>\n<tbody>\n")
		for _, r := range d.Runs {
			exit := "—"
			if r.Exit != nil {
				exit = fmt.Sprint(*r.Exit)
			}
			w("<tr><td data-label=\"seq\">%d</td><td class=\"ltr\" dir=\"ltr\" data-label=\"الأمر\">%s</td><td class=\"ltr tok\" dir=\"ltr\" data-label=\"التارجت\">%s</td>",
				r.Seq, html.EscapeString(r.Command), html.EscapeString(orDash(r.Target)))
			w("<td class=\"ltr tok\" dir=\"ltr\" data-label=\"اتشغّل\">%s</td><td data-label=\"exit\">%s</td><td class=\"ltr\" dir=\"ltr\" data-label=\"النتيجة\">%s</td></tr>\n",
				html.EscapeString(r.At), exit, html.EscapeString(trunc(r.Detail, 90)))
		}
		w("</tbody>\n</table>\n</div>\n")
	}
	w("</section>\n")

	// 7. Refusals.
	w("<section id=\"s7\">\n<h2>7. الرفض وأسبابه</h2>\n")
	if len(d.Refusals) == 0 {
		w("<p>مفيش حاجة اترفضت في الـ engagement ده.</p>\n")
	} else {
		w("<ul>\n")
		for _, r := range d.Refusals {
			w("<li>seq %d، <span class=\"ltr\" dir=\"ltr\">%s</span>، <span class=\"ltr\" dir=\"ltr\">%s</span>: %s</li>\n",
				r.Seq, html.EscapeString(r.At), html.EscapeString(orDash(r.Target)), html.EscapeString(r.Reason))
		}
		w("</ul>\n")
	}
	w("</section>\n")

	// 8. Scope and authorization.
	w("<section id=\"s8\">\n<h2>8. النطاق والتصريح</h2>\n<dl class=\"scope\">\n")
	row := func(k, v string, ltr bool) {
		cls := ""
		if ltr {
			cls = " class=\"ltr\" dir=\"ltr\""
		}
		w("<dt>%s</dt><dd%s>%s</dd>\n", html.EscapeString(k), cls, html.EscapeString(orDash(v)))
	}
	// A hash is a single token with no break in it, so it gets its own class:
	// the page breaks it only when the column is narrower than the digest.
	rowHash := func(k, v string) {
		w("<dt>%s</dt><dd class=\"ltr hash\" dir=\"ltr\">%s</dd>\n", html.EscapeString(k), html.EscapeString(orDash(v)))
	}
	row("الـ engagement", d.Scope.Engagement, false)
	row("التارجتس", strings.Join(d.Scope.Targets, ", "), true)
	row("التقنيات المسموحة", strings.Join(d.Scope.Techniques, ", "), true)
	row("فئات البروف المفتوحة", strings.Join(d.Scope.PayloadClasses, ", "), true)
	if d.Scope.Ports != "" {
		row("المنافذ", d.Scope.Ports, true)
	}
	row("النافذة", orDash(d.Scope.StartsAt)+" → "+orDash(d.Scope.EndsAt), true)
	// A 64-character hash has no break in it. On a phone it is wider than the
	// page, so it is marked as one token that may be broken: the only
	// alternative is a hash running off the screen, and a hash a reader cannot
	// read is a hash that cannot be checked.
	rowHash("هاش النطاق", d.Scope.Hash)
	row("التصريح", orDash(d.Scope.AuthorizedBy)+"، طريقة التصريح "+orDash(d.Scope.Method)+"، بتاريخ "+orDash(d.Scope.SignedAt), false)
	if d.Scope.AuthzMAC != "" {
		rowHash("هاش التصريح (HMAC)", d.Scope.AuthzMAC)
	}
	if d.Scope.AuthzSeq > 0 {
		line := fmt.Sprintf("رقم %d", d.Scope.AuthzSeq)
		if d.Scope.AuthzCount > 0 {
			line = fmt.Sprintf("رقم %d من %d", d.Scope.AuthzSeq, d.Scope.AuthzCount)
			if d.Scope.AuthzFirstAt != "" {
				line += "، وأول سجل في السلسلة بتاريخ " + d.Scope.AuthzFirstAt
			}
		}
		row("سجل التصريح", line+" في authorization.jsonl", false)
	}
	if d.Scope.AuthzCount > 0 {
		row("طول السلسلة", fmt.Sprintf("%d سجل. رقم أقل من رقم في تقرير أقدم معناه إن السجل اتقص بعد كده، حتى لو اللي فضل سليم.", d.Scope.AuthzCount), false)
	}
	row("أكّد النطاق", orDash(d.Scope.ConfirmedBy)+" بتاريخ "+orDash(d.Scope.ConfirmedAt), false)
	w("</dl>\n")
	if d.Scope.AuthzNote != "" {
		w("<p class=\"authz-note\">%s</p>\n", html.EscapeString(d.Scope.AuthzNote))
	}
	w("</section>\n")

	// 9. Coverage, from the ledger.
	w("<section id=\"s9\">\n<h2>9. التغطية: إيه اللي اتفحص وإيه اللي لأ</h2>\n")
	renderCoverageHTML(&b, d.Coverage)
	w("</section>\n")

	// 10. Limitations.
	w("<section id=\"s10\">\n<h2>10. الحدود</h2>\n<ul>\n")
	for _, l := range d.Coverage.Limitations {
		w("<li>%s</li>\n", html.EscapeString(l))
	}
	w("</ul>\n</section>\n")

	// 11. Approvals.
	w("<section id=\"s11\">\n<h2>11. تاريخ الموافقات</h2>\n")
	if len(d.Approvals) == 0 {
		w("<p>مفيش موافقة مسجلة غير تصريح النطاق اللي فوق.</p>\n")
	} else {
		w("<ul>\n")
		for _, a := range d.Approvals {
			w("<li>%s</li>\n", html.EscapeString(a))
		}
		w("</ul>\n")
	}
	w("</section>\n")

	// 12. Tools.
	w("<section id=\"s12\">\n<h2>12. الأدوات وإصداراتها</h2>\n")
	if len(d.ToolVersions) == 0 {
		w("<p>مفيش أداة خارجية اتشغلت، فمفيش إصدار تتكتب. البروفات كلها جوه الأداة نفسها.</p>\n")
	} else {
		w("<ul>\n")
		for _, t := range d.ToolVersions {
			w("<li class=\"ltr\" dir=\"ltr\">%s</li>\n", html.EscapeString(t))
		}
		w("</ul>\n")
	}
	w("</section>\n")

	// 13. Retest.
	w("<section id=\"s13\">\n<h2>13. إعادة الاختبار</h2>\n")
	renderRetestHTML(w, d.Retests)
	w("</section>\n")

	// 14. Campaign.
	w("<section id=\"s14\">\n<h2>14. الحملة يوم بيوم</h2>\n")
	renderCampaignHTML(w, d.Campaign, d.CampaignSummary)
	w("</section>\n")

	// 15. Analyst notes: the same list the markdown report prints, with the
	// same mark on the ones a model wrote. A door that dropped them would let
	// a reader of the HTML believe the report holds no notes at all.
	w("<section id=\"s15\">\n<h2>15. ملاحظات المحلّل</h2>\n")
	renderNotesHTML(w, d.Notes)
	w("</section>\n")

	// The footer repeats on every printed page, so a loose sheet still names the
	// chain it came from.
	w("<footer class=\"sig\"><span>هاش النطاق <span class=\"ltr\" dir=\"ltr\">%s</span></span>", html.EscapeString(orDash(ShortHash(d.Scope.Hash))))
	w("<span>آخر هاش في السلسلة <span class=\"ltr\" dir=\"ltr\">%s</span></span>", html.EscapeString(orDash(ShortHash(d.AuditHead))))
	w("<span>EINO %s · %s</span></footer>\n", html.EscapeString(d.EinoVersion), html.EscapeString(d.GeneratedAt))
	w("</body>\n</html>\n")
	// Same door as the markdown report: the HTML carries the same evidence.
	return redact.Redact(b.String())
}

func renderFindingHTML(b *strings.Builder, f ReportFinding) {
	w := func(format string, args ...any) { fmt.Fprintf(b, format, args...) }
	w("<article class=\"finding\" id=\"%s\">\n", html.EscapeString("f-"+f.ID))
	w("<h3>%s — %s</h3>\n", html.EscapeString(f.ID), html.EscapeString(f.Title))
	w("<p class=\"badges\"><span class=\"sev %s\">%s</span> <span class=\"conf\">%s</span>", sevClass(f.Severity), html.EscapeString(f.Severity), html.EscapeString(f.Confidence))
	if f.Class != "" {
		w(" <span class=\"cls ltr\" dir=\"ltr\">%s</span>", html.EscapeString(f.Class))
	}
	w("</p>\n<dl>\n")
	w("<dt>التارجت</dt><dd class=\"ltr\" dir=\"ltr\">%s</dd>\n", html.EscapeString(f.Target))
	w("<dt>matched_at</dt><dd class=\"ltr\" dir=\"ltr\">%s</dd>\n", html.EscapeString(orDash(f.MatchedAt)))
	w("<dt>اتشاف</dt><dd class=\"ltr\" dir=\"ltr\">%s</dd>\n", html.EscapeString(orDash(f.At)))
	if f.Seen > 1 {
		w("<dt>عدد المرات</dt><dd><span class=\"ltr\" dir=\"ltr\">%d</span>، آخرها <span class=\"ltr\" dir=\"ltr\">%s</span></dd>\n",
			f.Seen, html.EscapeString(orDash(f.LastAt)))
	}
	if f.LastOutcome == OutcomeNotObserved {
		w("<dt>آخر محاولة</dt><dd><strong>ملقتش الأثر</strong> (<span class=\"ltr\" dir=\"ltr\">%s</span>). ده مش حكم: إعادة الاختبار هي اللي تحدد إذا كان اتصلح ولا الاختبار ما اتنفذش.</dd>\n",
			html.EscapeString(orDash(f.LastAt)))
	}
	w("</dl>\n")

	w("<h4>الدليل</h4>\n")
	if len(f.EvidenceLines) > 0 {
		w("<pre class=\"ltr ev\" dir=\"ltr\">")
		for _, line := range f.EvidenceLines {
			w("%s\n", html.EscapeString(line))
		}
		w("</pre>\n")
	} else {
		w("<pre class=\"ltr ev\" dir=\"ltr\">%s</pre>\n", html.EscapeString(orDash(f.Evidence)))
	}
	if f.Control != "" {
		w("<p><strong>الطلب اللي اتقارن بيه:</strong> <span class=\"ltr\" dir=\"ltr\">%s</span></p>\n", html.EscapeString(f.Control))
	}
	if f.Observed != "" {
		w("<p><strong>الأثر اللي اتشاف:</strong> %s</p>\n", isolateURLs(html.EscapeString(f.Observed)))
	}
	if f.Replay != "" {
		w("<h4>إعادة التشغيل</h4>\n<pre class=\"ltr cmd\" dir=\"ltr\">%s</pre>\n", html.EscapeString(f.Replay))
	}
	if f.CWE != "" {
		w("<p><strong>CWE:</strong> <span class=\"ltr\" dir=\"ltr\">%s</span> — %s</p>\n", html.EscapeString(f.CWE), html.EscapeString(f.CWEName))
	} else {
		w("<p><strong>CWE:</strong> مش متسجل للفئة دي في خريطة الإصلاح، فمتخمناهوش.</p>\n")
	}
	if f.Remedy != "" {
		w("<p><strong>الإصلاح المقترح:</strong> %s</p>\n", html.EscapeString(f.Remedy))
	}
	if len(f.References) > 0 {
		w("<p><strong>مراجع:</strong></p>\n<ul class=\"refs\">\n")
		for _, r := range f.References {
			w("<li class=\"ltr\" dir=\"ltr\">%s</li>\n", html.EscapeString(r))
		}
		w("</ul>\n")
	}
	w("</article>\n")
}

// isolateURLs wraps every URL inside a run of Arabic prose in its own
// left-to-right element. Without it bidi reorders the ?, the & and the trailing
// slash inside a sentence, and the reader copies a URL that goes nowhere.
func isolateURLs(escaped string) string {
	// The Arabic comma and semicolon are not whitespace, so they have to be
	// excluded by hand or they end up inside the isolated span.
	re := regexp.MustCompile(`https?://[^\s<>"',،؛]+`)
	return re.ReplaceAllStringFunc(escaped, func(u string) string {
		return `<span class="ltr url" dir="ltr">` + u + `</span>`
	})
}

func sevClass(sev string) string {
	switch strings.ToLower(sev) {
	case "critical":
		return "critical"
	case "high":
		return "high"
	case "medium":
		return "medium"
	case "low":
		return "low"
	}
	return "info"
}

// reportCSS is inline on purpose: the file has to render with no network.
const reportCSS = `
:root { --ink:#141414; --muted:#5b5b5b; --line:#dcdcdc; --bg:#ffffff; }
* { box-sizing:border-box; }
html { background:var(--bg); }
body { margin:0 auto; padding:24px 18px 72px; max-width:52rem; color:var(--ink); background:var(--bg);
  font-family:"Segoe UI", Tahoma, "Noto Naskh Arabic", system-ui, sans-serif; line-height:1.75; font-size:16px; }
h1 { font-size:1.5rem; margin:0 0 .25rem; }
h2 { font-size:1.2rem; margin:2rem 0 .6rem; padding-bottom:.3rem; border-bottom:1px solid var(--line); }
h3 { font-size:1.05rem; margin:0 0 .5rem; }
h4 { font-size:.95rem; margin:1rem 0 .35rem; color:var(--muted); }
p, li, dd, dt { margin:.35rem 0; }
.meta { color:var(--muted); font-size:.9rem; margin:0 0 1rem; }
.ltr { direction:ltr; unicode-bidi:isolate; text-align:left; }
/* A digest has no break opportunity in it. It breaks only when the column is
   narrower than the hash, which on a phone it always is. */
.hash { overflow-wrap:anywhere; }
/* A URL inside a sentence moves to the next line as one piece. Left to wrap, the
   browser breaks it at a hyphen and the reader copies half of it. */
.url { white-space:nowrap; }
/* On a phone a 60-character URL is wider than the screen, and an unbreakable
   line widens the whole document. Below the column width the url wraps. */
@media (max-width:640px) {
  /* A url is an ascii token with no break in it: on a phone it wraps, because
     the alternative is a document wider than the screen. */
  .url { white-space:normal; overflow-wrap:anywhere; }
  /* Six columns in 375px is the wrong layout, not a wrapping problem. The
     ranked table keeps the overview (number, severity, title, confidence); the
     target and the class are single tokens that cannot shrink, and they are
     already written out in full in the finding body below. */
  .c-target, .c-class { display:none; }
  table { font-size:.78rem; }
  th, td { padding:4px 5px; }
  /* The run appendix is six columns of timestamps and commands. Squeezed into
     375px the timestamp is clipped to ")3 +02:00", so on a phone each run
     becomes its own card with every field labelled. */
  table.runs thead { display:none; }
  table.runs, table.runs tbody, table.runs tr, table.runs td { display:block; width:auto; }
  table.runs tr { border:1px solid var(--line); border-radius:8px; padding:8px 10px; margin:.5rem 0; }
  table.runs td { border:0; padding:2px 0; display:grid; grid-template-columns:max-content 1fr; gap:.5rem; }
  table.runs td::before { content:attr(data-label); color:var(--muted); font-size:.76rem; }
  table.runs td.tok { white-space:normal; overflow-wrap:anywhere; }
  table.campaign thead { display:none; }
  table.campaign, table.campaign tbody, table.campaign tr, table.campaign td { display:block; width:auto; }
  table.campaign tr { border:1px solid var(--line); border-radius:8px; padding:8px 10px; margin:.5rem 0; }
  table.campaign td { border:0; padding:2px 0; display:grid; grid-template-columns:max-content 1fr; gap:.5rem; }
  table.campaign td::before { content:attr(data-label); color:var(--muted); font-size:.76rem; }
  /* The finding's own fields are a two-column grid sized to the longest label.
     The matched_at url is wider than a phone, so the value column pushed the
     article 18px past its box. On a phone the pair stacks and the url wraps. */
  article.finding dl { grid-template-columns:1fr; }
  article.finding dt { margin-top:.4rem; }
  article.finding dd { overflow-wrap:anywhere; }
}
/* On screen the replay command must survive a copy, so it does not wrap: it
   scrolls. Print cannot scroll, so print wraps instead. */
pre.ltr { unicode-bidi:isolate; white-space:pre; overflow-x:auto; background:#f6f6f4; border:1px solid var(--line);
  border-radius:6px; padding:10px 12px; font-family:ui-monospace, "Courier New", monospace; font-size:.86rem; line-height:1.55; }
/* Two uses, two rules. The evidence block is for reading: it wraps, because a
   scrolled box with no visible handle reads as a line cut off at the edge. The
   replay command is for copying: it stays on one line and scrolls, because a
   wrapped command is a command the client cannot paste. */
pre.ev { white-space:pre-wrap; overflow-wrap:anywhere; }
pre.cmd { white-space:pre; overflow-x:auto; }
code, .cls { font-family:ui-monospace, "Courier New", monospace; font-size:.85rem; background:#f2f2ef; padding:1px 5px; border-radius:4px; white-space:nowrap; }
table { width:100%; border-collapse:collapse; margin:.6rem 0 1rem; font-size:.9rem; }
/* Arabic prose wraps between words. anywhere is for ascii tokens that would
   otherwise overflow; applied to an arabic cell it cuts words in half for no
   gain, which is unreadable on the first table the client sees. */
th, td { border:1px solid var(--line); padding:6px 8px; text-align:right; vertical-align:top; overflow-wrap:break-word; }
/* A host, an address or a class name is one token. A token that cannot break
   makes its column size to it instead of being chopped. */
.tok { white-space:nowrap; }
/* And when a token is wider than the column, the table scrolls inside its own
   box: the page itself never grows past the window. */
.tscroll { overflow-x:auto; }
th { background:#f6f6f4; font-weight:600; }
td.ltr, th.ltr { text-align:left; }
nav.toc { border:1px solid var(--line); border-radius:8px; padding:12px 18px; margin:1rem 0 2rem; background:#fafaf8; }
nav.toc h2 { border:0; margin:.2rem 0 .4rem; font-size:1rem; }
nav.toc ol { margin:.2rem 0 .6rem; padding-inline-start:1.4rem; }
nav.toc ul.findings-toc { list-style:none; margin:.2rem 0 .6rem; padding-inline-start:.2rem; }
nav.toc a { color:#1a4f8b; text-decoration:none; }
.counts, .risks, .refs { padding-inline-start:1.4rem; }
/* A reference is Latin, but it belongs to the Arabic column it sits in: it
   keeps its own direction and hugs the right edge instead of the far left. The
   marker is dropped: in an ltr item inside an rtl list the bullet lands on the
   left edge while the text moves right, and the two read as two items. Each
   entry is one url, so nothing is lost. */
ul.refs { list-style:none; padding-inline-start:0; }
.refs li { text-align:right; }
/* A reference is a long ascii url in a narrow column: it wraps at the column
   edge instead of running off the page. */
.refs li { overflow-wrap:anywhere; }
/* A severity badge is one word. Broken into HI / G / H inside its pill it stops
   being a badge and becomes three lines of noise. */
.sev { display:inline-block; padding:0 8px; border-radius:999px; font-size:.78rem; font-weight:700; color:#fff; white-space:nowrap; }
.sev.critical { background:#7a0b0b; } .sev.high { background:#b32020; } .sev.medium { background:#b06a00; }
.sev.low { background:#3f6b3f; } .sev.info { background:#5b5b5b; }
.conf { color:var(--muted); font-size:.82rem; }
article.finding { border:1px solid var(--line); border-radius:8px; padding:14px 16px; margin:1.2rem 0; }
article.finding dl { display:grid; grid-template-columns:max-content 1fr; gap:.2rem .8rem; margin:.4rem 0 .8rem; }
article.finding dt { color:var(--muted); font-size:.88rem; }
article.finding dd { margin:0; }
/* The one sentence about what the digest proves. It is a limit, not a boast:
   set apart so a client reads it as part of the scope section, not as small
   print. */
.authz-note { background:#f6f6f4; border-inline-start:3px solid var(--line); padding:8px 12px; font-size:.92rem; color:#3d3d3d; }
/* The coverage sentence a client quotes. It is the one line that says how much
   of the opened scope was actually exercised, so it is set apart from the
   tables that back it up. */
.retest { border:1px solid var(--line); border-radius:8px; padding:12px 14px; margin:1rem 0; }
.retest h3 { margin:.1rem 0 .5rem; font-size:1rem; }
.retest dl { display:grid; grid-template-columns:max-content 1fr; gap:.2rem .8rem; margin:.2rem 0 .6rem; }
.retest dt { color:var(--muted); font-size:.88rem; }
.retest dd { margin:0; }
.rt-confirmed { color:#7a0b0b; font-weight:700; }
.rt-fixed { color:#3f6b3f; font-weight:700; }
.rt-changed { color:#b06a00; font-weight:700; }
.rt-not-reproducible { color:#5b5b5b; font-weight:700; font-style:italic; }
.cov-summary { background:#f6f6f4; border-inline-start:3px solid #1a4f8b; padding:8px 12px; margin:.6rem 0 1.2rem; font-weight:600; }
.cov-target { margin:1.4rem 0 .4rem; font-size:1rem; }
.cov-counts { color:var(--muted); font-weight:400; font-size:.86rem; }
/* A class name is one token and a state is one word: neither is allowed to
   break, and the numbers cell wraps between its three short phrases. */
table.cov td.cov-state { white-space:nowrap; }
.st-found { color:#7a0b0b; font-weight:600; }
.st-blocked { color:#b06a00; font-weight:600; }
.st-skipped, .st-nothing-to-test { color:var(--muted); }
/* An outside marker in a right-to-left list lands on the left edge while the
   text hugs the right, so one item reads as a bullet and a line. Inside keeps
   the marker with the first word it belongs to. */
ul.gaps, ul.counts, ul.risks, ul.cov-notes, ul.notes { list-style-position:inside; padding-inline-start:0; }
ul.notes li { margin:.6rem 0; padding:.5rem .7rem; border:1px solid var(--line); border-radius:6px; }
ul.notes .note-head { color:var(--muted); font-size:.85rem; }
ul.notes li.model { border-inline-start:3px solid #b26a00; }
ul.notes .note-mark { font-weight:600; }
ul.notes p { margin:.3rem 0 0; }
ul.gaps li, ul.cov-notes li { margin:.35rem 0; }
.cov-flag { color:#b32020; }
.cov-skipped { color:var(--muted); font-size:.9rem; }
.empty { background:#fff6e5; border:1px solid #e6cfa0; border-radius:6px; padding:10px 12px; }
footer.sig { position:static; margin-top:2.5rem; display:flex; flex-wrap:wrap; gap:6px 16px; justify-content:space-between;
  font-size:.72rem; color:var(--muted); background:var(--bg); border-top:1px solid var(--line); padding:6px 12px; }
@media print {
  /* The bottom margin is 22mm so the running footer has its own strip: the
     footer is fixed, so it repeats on every page, and the page has to leave it
     room or it prints on top of the last rows. */
  @page { size:A4; margin:16mm 13mm 22mm; }
  body { max-width:none; padding:0; font-size:11pt; }
  nav.toc { page-break-after:always; break-after:page; }
  section { break-inside:auto; }
  /* A findings section starts a page with its heading, and every finding after
     the first starts its own page: the heading never sits alone at a bottom and
     no page is left half empty. */
  section#s3, section#s4 { page-break-before:always; break-before:page; }
  article.finding { border:0; padding:0; }
  article.finding + article.finding { page-break-before:always; break-before:page; }
  h2, h3, h4 { page-break-after:avoid; break-after:avoid; }
  table, pre, article.finding dl { page-break-inside:avoid; break-inside:avoid; }
  /* The coverage table is longer than a page can hold; keeping it whole pushes
     it to the next page and leaves half a page blank, so it breaks between rows
     and repeats its head instead. A single row never splits. */
  table.cov { page-break-inside:auto; break-inside:auto; }
  table.cov thead { display:table-header-group; }
  table.cov tr { page-break-inside:avoid; break-inside:avoid; }
  /* Print cannot scroll, so here the code block wraps instead of being clipped. */
  pre.ltr { white-space:pre-wrap; word-break:break-word; }
  a { color:inherit; text-decoration:none; }
  /* A page torn out of the middle of the report has to name its own chain, so
     the footer repeats on every printed page. It is fixed, and the 22mm bottom
     margin above is the strip it lives in. */
  footer.sig { position:fixed; bottom:0; left:0; right:0; }
}
`

// WriteReportHTML writes the self-contained page next to the other two files.
func WriteReportHTML(dir string, d ReportData, now time.Time) (string, error) {
	md, _ := ReportPaths(dir, now)
	path := strings.TrimSuffix(md, ".md") + ".html"
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return "", err
	}
	if err := os.WriteFile(path, []byte(RenderReportHTML(d)), 0o600); err != nil {
		return "", err
	}
	return path, nil
}

// WriteReportJSON writes only the JSON export, for a caller that asked for it
// alone.
func WriteReportJSON(dir string, d ReportData, now time.Time) (string, error) {
	md, js := ReportPaths(dir, now)
	if err := os.MkdirAll(filepath.Dir(js), 0o700); err != nil {
		return "", err
	}
	raw, err := ReportJSON(d)
	if err != nil {
		return "", err
	}
	if err := os.WriteFile(js, raw, 0o600); err != nil {
		return "", err
	}
	_ = md
	return js, nil
}

// renderNotesHTML writes section 15: one item per note, with who wrote it.
func renderNotesHTML(w func(string, ...any), notes []Note) {
	if len(notes) == 0 {
		w("<p>مفيش ملاحظات مكتوبة على ال engagement ده.</p>\n")
		return
	}
	w("<ul class=\"notes\">\n")
	for _, n := range notes {
		where := n.Target
		if n.Service != "" {
			where += " (" + n.Service + ")"
		}
		if where == "" {
			where = "الengagement"
		}
		mark, cls := "human note", "human"
		if n.Origin == NoteOriginModel {
			mark, cls = "model note", "model"
		}
		w("<li class=\"note %s\"><span class=\"note-head\"><span class=\"ltr\" dir=\"ltr\">%s</span> · <span class=\"ltr\" dir=\"ltr\">%s</span> · <span class=\"ltr note-mark\" dir=\"ltr\">%s</span> · seq %d</span><p>%s</p></li>\n",
			cls, html.EscapeString(n.At), html.EscapeString(where), mark, n.Seq, html.EscapeString(n.Text))
	}
	w("</ul>\n")
}

// renderCampaignHTML writes section 14: one row per day, and under the table the
// classes that ran that day.
func renderCampaignHTML(w func(string, ...any), days []ReportDay, summary string) {
	if len(days) == 0 {
		w("<p class=\"empty\">مفيش أي يوم فيه شغل مسجّل في الـ engagement ده، فمفيش حملة تتكتب.</p>\n")
		return
	}
	w("<p class=\"cov-summary\">%s</p>\n", html.EscapeString(summary))
	w("<div class=\"tscroll\">\n<table class=\"campaign\">\n<thead><tr><th>اليوم</th><th>تشغيل</th><th>طلبات</th><th>فئات</th><th>نتائج جديدة</th><th>اتشافت تاني</th><th>إعادة اختبار</th></tr></thead>\n<tbody>\n")
	for _, d := range days {
		w("<tr><td class=\"ltr tok\" dir=\"ltr\" data-label=\"اليوم\">%s</td><td data-label=\"تشغيل\">%d</td><td data-label=\"طلبات\">%d</td><td data-label=\"فئات\">%d</td><td data-label=\"نتائج جديدة\">%d</td><td data-label=\"اتشافت تاني\">%d</td><td data-label=\"إعادة اختبار\">%d</td></tr>\n",
			html.EscapeString(d.Day), d.Runs, d.Requests, len(d.Classes), d.Findings, d.SeenAgain, d.Retests)
	}
	w("</tbody>\n</table>\n</div>\n")
	// One line per day, the whole line isolated left to right: the date and the
	// classes are both latin runs, and two latin runs in an Arabic paragraph
	// swap places at the line break.
	for _, d := range days {
		if len(d.Classes) == 0 {
			continue
		}
		w("<p class=\"cov-skipped\"><span dir=\"ltr\">%s: %s</span></p>\n",
			html.EscapeString(d.Day), html.EscapeString(strings.Join(d.Classes, ", ")))
	}
}

// renderRetestHTML writes section 13. Each finding carries what it was, when
// it was found, when it was checked again, the verdict, the reason in words and
// the request that was replayed. A report with no retest says so instead of
// printing an empty table.
func renderRetestHTML(w func(string, ...any), rs []ReportRetest) {
	if len(rs) == 0 {
		w("<p class=\"empty\">مفيش إعادة اختبار في الـ engagement ده: مفيش ولا نتيجة اتفحصت تاني بعد ما اتسجلت، فالسكشن ده فاضي عن قصد.</p>\n")
		return
	}
	w("<p class=\"cov-summary\">%s</p>\n", html.EscapeString(retestSummaryMD(rs)))
	for _, r := range rs {
		w("<article class=\"retest\">\n<h3><span class=\"ltr\" dir=\"ltr\">%s</span> — <span class=\"rt-%s\">%s</span></h3>\n",
			html.EscapeString(r.FindingID), html.EscapeString(r.Verdict), html.EscapeString(verdictArabic(r.Verdict)))
		w("<dl>\n")
		w("<dt>الفئة</dt><dd class=\"ltr\" dir=\"ltr\">%s</dd>\n", html.EscapeString(r.Class))
		w("<dt>التارجت</dt><dd class=\"ltr\" dir=\"ltr\">%s</dd>\n", html.EscapeString(r.Target))
		if r.Param != "" {
			w("<dt>الباراميتر</dt><dd class=\"ltr\" dir=\"ltr\">%s</dd>\n", html.EscapeString(r.Param))
		}
		w("<dt>اتسجلت</dt><dd class=\"ltr\" dir=\"ltr\">%s</dd>\n", html.EscapeString(orDash(r.OriginalAt)))
		w("<dt>اتعاد اختبارها</dt><dd class=\"ltr\" dir=\"ltr\">%s</dd>\n", html.EscapeString(orDash(r.RetestedAt)))
		w("</dl>\n")
		w("<p><strong>السبب:</strong> %s</p>\n", html.EscapeString(retestReasonArabic(r)))
		if r.Request.URL != "" {
			w("<h4>الطلب اللي اتبع</h4>\n<pre class=\"ltr ev\" dir=\"ltr\">%s</pre>\n", html.EscapeString(r.Request.URL))
		}
		if r.Response.Status != 0 {
			w("<p><strong>الرد:</strong> <span class=\"ltr\" dir=\"ltr\">%d</span>، %d بايت، هاش <span class=\"ltr\" dir=\"ltr\">%s</span></p>\n",
				r.Response.Status, r.Response.Length, html.EscapeString(ShortHash(r.Response.Hash)))
		}
		if r.Response.Excerpt != "" {
			w("<pre class=\"ltr ev\" dir=\"ltr\">%s</pre>\n", html.EscapeString(r.Response.Excerpt))
		}
		if r.Replay != "" {
			w("<h4>إعادة التشغيل</h4>\n<pre class=\"ltr cmd\" dir=\"ltr\">%s</pre>\n", html.EscapeString(r.Replay))
		}
		w("</article>\n")
	}
}

// renderCoverageHTML writes section 9 as one table per target. The class name is
// a single token that cannot break and the state is one word, so the table holds
// three columns at phone width without dropping one or splitting a word; the
// numbers are three short phrases that wrap between themselves.
func renderCoverageHTML(b *strings.Builder, cov ReportCoverage) {
	w := func(format string, args ...any) { fmt.Fprintf(b, format, args...) }
	led := cov.Ledger
	if led == nil || led.Cells == 0 {
		w("<p class=\"empty\">مفيش أي فحص مسجّل في الـ engagement ده، فمفيش تغطية تتكلم عنها.</p>\n")
		return
	}
	w("<p class=\"cov-summary\">%s</p>\n", html.EscapeString(led.Summary))
	for _, t := range led.Targets {
		if len(t.Cells) == 0 {
			continue
		}
		w("<h3 class=\"cov-target\"><span class=\"ltr tok\" dir=\"ltr\">%s</span>", html.EscapeString(t.Target))
		if t.Discovered {
			w(" <span class=\"cov-counts\">%d تشغيل، %d طلب، %d باراميتر على %d صفحة</span></h3>\n",
				t.Runs, t.Requests, len(t.Params), t.Pages)
		} else {
			w(" <span class=\"cov-counts\">%d تشغيل، %d طلب، مفيش discovery</span></h3>\n",
				t.Runs, t.Requests)
		}
		var skipped []string
		var rows []CoverageCell
		for _, cell := range t.Cells {
			if cell.State == CovSkipped {
				skipped = append(skipped, cell.Activity)
				continue
			}
			rows = append(rows, cell)
		}
		if len(rows) > 0 {
			w("<div class=\"tscroll\">\n<table class=\"cov\">\n<thead><tr><th>الفئة</th><th>الحالة</th><th>الأرقام</th></tr></thead>\n<tbody>\n")
			for _, cell := range rows {
				params := "—"
				switch {
				case cell.Found > 0:
					params = fmt.Sprintf("<span class=\"ltr\" dir=\"ltr\">%d/%d</span>", len(cell.Probed), cell.Found)
				case len(cell.Probed) > 0:
					params = fmt.Sprintf("%d (مفيش discovery)", len(cell.Probed))
				}
				w("<tr><td class=\"ltr tok\" dir=\"ltr\">%s</td><td class=\"cov-state st-%s\">%s</td>",
					html.EscapeString(cell.Activity), html.EscapeString(cell.State), html.EscapeString(stateArabic(cell.State)))
				w("<td class=\"cov-nums\">طلبات %d · باراميترات %s · نتائج %d</td></tr>\n",
					cell.Requests, params, cell.Findings)
			}
			w("</tbody>\n</table>\n</div>\n")
		}
		if len(skipped) > 0 {
			w("<p class=\"cov-skipped\">%d فئة ما اتجربتش على التارجت ده خالص: <span class=\"ltr\" dir=\"ltr\">%s</span>. كلها في القايمة اللي تحت بالسبب.</p>\n",
				len(skipped), html.EscapeString(strings.Join(skipped, ", ")))
		}
	}
	w("<h3>اللي لسه من غير اختبار، والسبب</h3>\n")
	if gaps := coverageGaps(led); len(gaps) == 0 {
		w("<p>مفيش: كل زوج (تارجت × فئة) اتنفذ على كل المدخلات اللي اتلقت.</p>\n")
	} else {
		w("<ul class=\"gaps\">\n")
		for _, g := range gaps {
			if len(g.Classes) == 0 {
				w("<li><span class=\"ltr tok\" dir=\"ltr\">%s</span> — %s</li>\n",
					html.EscapeString(g.Target), html.EscapeString(g.Reason))
				continue
			}
			_ = g
			w("<li><span class=\"ltr tok\" dir=\"ltr\">%s</span> × %d فئة (<span class=\"ltr\" dir=\"ltr\">%s</span>) — %s</li>\n",
				html.EscapeString(g.Target), len(g.Classes), html.EscapeString(strings.Join(g.Classes, ", ")), html.EscapeString(g.Reason))
		}
		w("</ul>\n")
	}
	if len(led.Closed) > 0 || len(led.RefusedInCode) > 0 || len(led.Flags) > 0 {
		w("<ul class=\"cov-notes\">\n")
		if len(led.Closed) > 0 {
			w("<li>فئات مقفولة في النطاق (%d)، ومفيش أي فحص عليها: <span class=\"ltr\" dir=\"ltr\">%s</span>. ده قرار نطاق مش نتيجة فحص.</li>\n",
				len(led.Closed), html.EscapeString(strings.Join(led.Closed, ", ")))
		}
		if len(led.RefusedInCode) > 0 {
			w("<li>مرفوضة في الكود، ومفيش تصريح بيفتحها: <span class=\"ltr\" dir=\"ltr\">%s</span>.</li>\n",
				html.EscapeString(strings.Join(led.RefusedInCode, ", ")))
		}
		for _, f := range led.Flags {
			w("<li class=\"cov-flag\">تحذير على السجل: %s</li>\n", html.EscapeString(f))
		}
		w("</ul>\n")
	}
}

// isolateTokens wraps the ascii runs inside an Arabic line - a class name, a
// host - so bidi does not move them to the wrong end of the sentence.
func isolateTokens(escaped string) string {
	return tokenPattern.ReplaceAllStringFunc(escaped, func(m string) string {
		if strings.ContainsAny(m, "\\u0600\\u06ff") {
			return m
		}
		return "<span class=\"ltr\" dir=\"ltr\">" + m + "</span>"
	})
}

// tokenPattern matches a run of ascii word characters, dots, dashes, colons and
// slashes: the shape of a host, a class or a URL path.
var tokenPattern = regexp.MustCompile(`[A-Za-z0-9][A-Za-z0-9._:/\\-]*`)
