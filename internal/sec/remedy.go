package sec

import (
	"fmt"
	"strings"
)

// Remedy is what a reader needs to fix one kind of finding: the weakness class,
// a short instruction in Arabic, and where to read more. It is written once per
// class, not per finding, so the same weakness reads the same way every time.
type Remedy struct {
	CWE        string
	Name       string
	Fix        string
	References []string
}

// remedyByClass maps a proof class to the weakness it proves. A finding that
// carries a class tag with no entry here still reports: the report says the
// class is not mapped instead of inventing a CWE.
var remedyByClass = map[string]Remedy{
	ProofStoredXSS: {
		CWE:  "CWE-79",
		Name: "Improper Neutralization of Input During Web Page Generation (Cross-site Scripting)",
		Fix: "اهرب كل قيمة بتتكتب في الصفحة حسب مكانها: HTML escape للنص، وattribute escape للـ attributes، " +
			"ومتحطش مدخلات المستخدم جوه <script>. الأفضل تستخدم templating engine بيهرب لوحده، " +
			"وزوّد Content-Security-Policy تمنع الـ inline script كخط دفاع تاني.",
	},
	ProofEcho: {
		CWE:  "CWE-116",
		Name: "Improper Encoding or Escaping of Output",
		Fix: "أي مدخل بيرجع في الصفحة لازم يتعمله encoding حسب سياقه، ولو الصفحة مش محتاجة ترجّعه " +
			"مترجّعوش خالص. اتأكد إن الـ escaping بيحصل وقت العرض، مش وقت الاستقبال.",
	},
	ProofSSTI: {
		CWE:  "CWE-1336",
		Name: "Improper Neutralization of Special Elements Used in a Template Engine",
		Fix: "متبنيش قوالب من مدخلات المستخدم خالص. لو لازم، استخدم قوالب ثابتة وبيانات بس، " +
			"وقيّد الـ engine بحيث ميقدرش ينادي دوال أو يقرأ ملفات.",
	},
	ProofRedirect: {
		CWE:  "CWE-601",
		Name: "URL Redirection to Untrusted Site (Open Redirect)",
		Fix: "اقبل redirect بس لقيم من قائمة مسموحة أو مسارات نسبية جوه نفس الموقع، " +
			"وارفض أي قيمة فيها scheme أو // أو host تاني، وقارن الـ host بعد الـ parsing.",
	},
	ProofCORS: {
		CWE:  "CWE-942",
		Name: "Permissive Cross-domain Policy with Untrusted Domains",
		Fix: "مترجّعش Access-Control-Allow-Origin بالقيمة اللي جاية في الطلب مع credentials. " +
			"حدد origins معروفة في قائمة، وللقراءة الحساسة استخدم token مش cookie.",
	},
	ProofCMDI: {
		CWE:  "CWE-78",
		Name: "Improper Neutralization of Special Elements used in an OS Command (OS Command Injection)",
		Fix: "شيل الـ shell من النص خالص: نادي البرنامج بـ argv array مش string، ومرر القيم كـ arguments. " +
			"لو لازم تمرر قيمة، تحقق منها بقائمة مسموحة (allowlist) مش بحجب حروف.",
	},
	ProofTime: {
		CWE:  "CWE-89",
		Name: "Improper Neutralization of Special Elements used in an SQL Command (SQL Injection)",
		Fix: "استخدم prepared statements / parameterized queries لكل قيمة، ومتبنيش استعلام بـ string " +
			"concatenation. الحل مش escaping، الحل إن القيمة تروح كـ parameter.",
	},
	ProofDifferential: {
		CWE:  "CWE-89",
		Name: "Improper Neutralization of Special Elements used in an SQL Command (SQL Injection)",
		Fix: "استخدم prepared statements / parameterized queries لكل قيمة، ومتبنيش استعلام بـ string " +
			"concatenation. اختبر إن نفس القيمة بترجع نفس النتيجة لما تتحط كـ parameter.",
	},
	ProofAuthz: {
		CWE:  "CWE-639",
		Name: "Authorization Bypass Through User-Controlled Key (IDOR)",
		Fix: "افحص ملكية الكائن على السيرفر في كل طلب: خُد الـ id من الطلب، واتأكد إن المستخدم " +
			"اللي داخل هو صاحب الكائن أو ليه صلاحية عليه، قبل ما ترجّع أي حاجة.",
	},
	ProofHeaders: {
		CWE:  "CWE-693",
		Name: "Protection Mechanism Failure",
		Fix: "زوّد الهيدرز الأمنية على كل المسارات: Content-Security-Policy، X-Content-Type-Options: nosniff، " +
			"X-Frame-Options أو frame-ancestors، Strict-Transport-Security، وReferrer-Policy.",
	},
	ProofGraphQL: {
		CWE:  "CWE-200",
		Name: "Exposure of Sensitive Information to an Unauthorized Actor",
		Fix: "اقفل الـ introspection في الإنتاج، وحدد عمق وكومبلكسيتي الاستعلامات، " +
			"وطبّق نفس قواعد الصلاحيات على كل field مش على الـ endpoint بس.",
	},
	ProofUpload: {
		CWE:  "CWE-434",
		Name: "Unrestricted Upload of File with Dangerous Type",
		Fix: "اقبل امتدادات وأنواع قليلة معروفة (allowlist)، وافحص المحتوى مش الامتداد، " +
			"وخزّن الملفات بره الـ web root أو في storage مخصص، واسم الملف يتولّد عندك مش من المستخدم.",
	},
	ProofTraversal: {
		CWE:  "CWE-22",
		Name: "Improper Limitation of a Pathname to a Restricted Directory (Path Traversal)",
		Fix: "متبنيش مسار ملف من مدخل المستخدم. لو لازم، حوّل الاسم لـ base name بس، وقارن المسار " +
			"النهائي بعد الـ clean بجذر مسموح، وارفض أي مسار بيخرج بره.",
	},
	ProofSSRF: {
		CWE:  "CWE-918",
		Name: "Server-Side Request Forgery (SSRF)",
		Fix: "اقبل URLs من قائمة مسموحة بس، وارفض العناوين الداخلية والـ metadata (127.0.0.0/8، 10/8، " +
			"172.16/12، 192.168/16، 169.254.169.254)، واتحقق بعد الـ DNS resolution كمان مش قبلها.",
	},
	ProofXXE: {
		CWE:  "CWE-611",
		Name: "Improper Restriction of XML External Entity Reference",
		Fix: "اقفل الـ external entities والـ DTDs في الـ XML parser (resolve_entities=False, " +
			"load_dtd=False)، ولو مش محتاج XML استخدم JSON.",
	},
	ProofMassAssign: {
		CWE:  "CWE-915",
		Name: "Improperly Controlled Modification of Dynamically-Determined Object Attributes",
		Fix: "خُد الحقول اللي بتقبلها بقائمة صريحة (allowlist) لكل endpoint، وامنع أي حقل مش متوقع، " +
			"ومتستخدمش mass binding للـ model كله من الطلب.",
	},
}

// TitleFor is the client-facing name of what a class proves, so a report does
// not print the tool's internal class name as a finding title.
var titleByClass = map[string]string{
	ProofStoredXSS:    "stored cross-site scripting",
	ProofEcho:         "reflected input that is not escaped",
	ProofSSTI:         "server-side template injection",
	ProofRedirect:     "open redirect",
	ProofCORS:         "permissive CORS that lets another origin read the answer",
	ProofCMDI:         "OS command injection",
	ProofTime:         "blind SQL injection (time based)",
	ProofDifferential: "SQL injection (the answer changes with the payload)",
	ProofAuthz:        "one account can read another account's object",
	ProofHeaders:      "missing security headers",
	ProofGraphQL:      "GraphQL schema readable without authorization",
	ProofUpload:       "uploaded file served back from the site",
	ProofTraversal:    "path traversal (file read outside the web root)",
	ProofSSRF:         "server-side request forgery",
	ProofXXE:          "XML external entity",
	ProofMassAssign:   "mass assignment on a field the form does not offer",
}

// TitleFor returns the readable name of a class, and whether one is mapped.
func TitleFor(class string) (string, bool) {
	t, ok := titleByClass[strings.TrimSpace(class)]
	return t, ok
}

// RemedyFor returns the remedy for a proof class, and whether there is one.
func RemedyFor(class string) (Remedy, bool) {
	r, ok := remedyByClass[strings.TrimSpace(class)]
	return r, ok
}

// ClassOfFinding reads the class tag a finding was stored with.
func ClassOfFinding(f Finding) string {
	for _, t := range f.Tags {
		if strings.HasPrefix(t, "class:") {
			return strings.TrimPrefix(t, "class:")
		}
	}
	return ""
}

// CWELink is the definition page for a CWE id.
func CWELink(cwe string) string {
	n := strings.TrimPrefix(strings.TrimSpace(cwe), "CWE-")
	if n == "" {
		return ""
	}
	return "https://cwe.mitre.org/data/definitions/" + n + ".html"
}

// observedArabic says what the proof actually saw, in Arabic, with the technical
// tokens (the parameter, the status, the canary URL) left exactly as they are.
// It reads the structured record, not the English sentence, so the claim and the
// evidence cannot drift apart. A class with no sentence here falls back to the
// record's own words rather than to a guess.
func observedArabic(p *ProofRecord, param string) string {
	if p == nil {
		return ""
	}
	status := ""
	if p.Response.Status > 0 {
		status = fmt.Sprintf("%d", p.Response.Status)
	}
	loc := p.Response.Headers["Location"]
	acao := p.Response.Headers["Access-Control-Allow-Origin"]
	cred := p.Response.Headers["Access-Control-Allow-Credentials"]
	name := param
	if name == "" {
		name = "المعامل"
	}
	withStatus := func(s string) string {
		if status == "" {
			return s
		}
		return s + " (HTTP " + status + ")"
	}
	switch p.Class {
	case ProofEcho:
		return "المدخل اللي اسمه " + name + " بيتعرض في الصفحة زي ما هو من غير escaping: رجع بنفس الأقواس مرتين، " +
			"ورد الصفحة من غير القيمة دي مكانش فيه. ده معناه إن الصفحة بتحقن مدخلات المستخدم في الـ HTML زي ما هي."
	case ProofStoredXSS:
		return "الماركر اللي اتحفظ من session كتب، رجع خام في صفحة تانية اتقرت من session تاني مرتين، " +
			"والصفحة دي مكانش فيها الماركر قبل الكتابة. الكتابة اللي عملناها اتسمّت في السجل بالكائن اللي اتغير."
	case ProofRedirect:
		s := "الـ parameter " + name + " هو اللي بيحدد الـ Location، و" + withStatus("السيرفر وجّه المتصفح بعيد عن الموقع")
		if loc != "" {
			s = "الـ parameter " + name + " هو اللي بيحدد الـ Location، و" + withStatus("السيرفر رد") +
				" ووجّه المتصفح لـ " + loc
		}
		return s + "، وده اتكرر مرتين، والطلب اللي بالقيمة الأصلية مكانش بيروح هناك. " +
			"ده معناه إن أي حد يقدر يخلي اللينك بتاع الموقع يودّي على موقع تاني."
	case ProofSSTI:
		return "التعبير الحسابي اللي اتبعت في " + name + " اتحسب جوه template على السيرفر ورجع الناتج مع التوكن مرتين، " +
			"فالقيمة بتتنفّذ على السيرفر مش بتتعرض كنص."
	case ProofCORS:
		s := "السيرفر رد على الـ origin بتاعنا"
		if acao != "" {
			s = "السيرفر رد بهيدر Access-Control-Allow-Origin بالقيمة " + acao + " على الـ origin بتاعنا"
		}
		if cred != "" {
			s += " مع Access-Control-Allow-Credentials بالقيمة " + cred
		}
		return s + "، فموقع تاني يقدر يقرا رد مصادق عليه من المتصفح بتاع المستخدم."
	case ProofCMDI:
		return "في تأخير مقاس في رد السيرفر لما القيمة دي اتبعتت في " + name + "، والتأخير اتكرر فوق انتشار الـ control، " +
			"وده بيوري إن الأمر بيوصله تنفيذ على السيرفر."
	case ProofTime:
		return "زمن الرد زاد زيادة مقاسة مع الـ payload في " + name + "، والزيادة اتكررت وعدّت انتشار الـ control، " +
			"وده شكل blind injection بيوصل لاستعلام."
	case ProofDifferential:
		return "الرد اتغير مع الـ payload في " + name + " وبطريقة مختلفة عن الـ control، والفرق اتكرر، " +
			"فالقيمة دي بتوصل لاستعلام في السيرفر."
	case ProofAuthz:
		return "نفس الكائن اتقرا من session تاني بنفس البايتات بالظبط، فالحساب التاني بيقدر يقرا حاجة مش بتاعته."
	case ProofHeaders:
		return "ده قياس للهيدرز على المسار ده، مش استغلال: السجل بيوري الهيدرز زي ما هي، ومفيش تأكيد أثر."
	case ProofGraphQL:
		return "الـ endpoint رد بمخطط كامل (schema) و root query type من غير تصريح، فالـ schema مقروء لأي حد."
	case ProofUpload:
		return "الملف اللي اترفع اتخدم تاني من نفس الـ URL مرتين، يعني الملف اتحفظ على السيرفر ومتاح للقراءة."
	case ProofTraversal:
		return "التوكن اللي كان مزروع في ملف رجع في الرد مرتين، فالـ parameter " + name + " بيقرا ملفات بره الـ web root."
	case ProofSSRF:
		return "السيرفر جاب محتوى من تارجت داخلي ورد بيه في الصفحة، فالمعامل " + name + " بيخلي السيرفر يطلب عناوين داخلية."
	case ProofXXE:
		return "الـ XML parser حلّ الـ external entity وقرا الملف اللي كان مزروع: التوكن رجع في الرد."
	case ProofMassAssign:
		s := "الكائن قبل حقل مش موجود في الفورم"
		if name != "" {
			s = "الكائن قبل الحقل " + name + " اللي الفورم مش بيقدمه"
		}
		return s + "، وقراه تاني في الرد، واللي اتغير اتكتب في السجل بالقيمة اللي اتبعتت وقيمة الكائن قبلها."
	}
	return ""
}
