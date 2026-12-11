package sec

import (
	"fmt"
	"strings"
)

// Payload classes are what a proof is allowed to do to a target. They are
// separate from the technique (recon, enum, vuln, web) on purpose: a scope can
// allow web testing and still forbid every payload, and a model can never
// derive permission from how bad a finding looks.

const (
	// Open classes change nothing on the target: they read what came back.
	ProofEcho         = "proof.echo"
	ProofDifferential = "proof.differential"
	// ProofEnum compares one identity that is known to exist against a made-up
	// one of the same shape. Enumeration is not an injection: no quote and no
	// parenthesis breaks anything, and the differential class cannot see it.
	// What it looks like is a page that answers a real account differently from
	// a bogus one, and that is a fact about the response, not about a payload.
	ProofEnum = "proof.enum"
	ProofTime = "proof.time"
	// ProofSSTI asks a template engine to do arithmetic. Open: the answer is a
	// number in a response, and nothing on the target changes.
	ProofSSTI = "proof.ssti"
	// ProofRedirect checks whether the parameter decides where the browser
	// goes. The target of the check is a reserved domain that never resolves,
	// so nothing and nobody is sent anywhere.
	ProofRedirect = "proof.redirect"
	// ProofCORS asks whether the site lets our origin read an authenticated
	// answer. It sends one header and reads what comes back.
	ProofCORS = "proof.cors"
	// ProofCMDI asks the parameter to run a one second sleep and measures the
	// answer against the control's own spread, not against zero.
	ProofCMDI = "proof.cmdi"
	// ProofAuthz compares two sessions on one object. It proves a bypass only
	// when the two sessions differ and the answers are byte-identical.
	ProofAuthz = "proof.authz"
	// ProofBOLA is a different claim from authz: not "a session saw another
	// session's object" but "a record that names its owner came back to a
	// request that should not have seen it". Most of an app is readable on
	// purpose, so readable alone is never enough.
	ProofBOLA = "proof.bola"
	// ProofHeaders measures the headers and the certificate as they are. It is
	// low severity and it never confirms: a missing header is not a finding
	// without a rule that names it.
	ProofHeaders = "proof.headers"
	// ProofRead proves a file read through the parameter by finding a canary
	// token that was planted in a file on the target. It is a grant class.
	ProofTraversal = "proof.traversal"
	// ProofSSRF asks whether the parameter fetches a URL: the answer carries
	// content from an internal target we name, or the token from a planted file.
	ProofSSRF = "proof.ssrf"
	// ProofXXE asks whether the XML parser resolves an external entity pointing
	// at a file whose token we planted.
	ProofXXE = "proof.xxe"
	// ProofStoredXSS posts a marker in one session and reads it back from another
	// page in a second session. Grant class, because it writes on the target.
	ProofStoredXSS = "proof.storedxss"
	// ProofMassAssign sends a field the form does not have and reads the object
	// back to see whether it changed. Grant class.
	ProofMassAssign = "proof.massassign"
	// ProofOOB needs a listener we host, so it is never on by default.
	ProofOOB = "proof.oob"
	// ProofGraphQL asks an endpoint to describe its schema.
	ProofGraphQL = "proof.graphql"
	// ProofUpload posts one canary text file and reads it back.
	ProofUpload = "proof.upload"
)

// Capability classes are normal work: they are opened in the engagement scope
// file like any other class, and once opened nothing asks again.
const (
	ProofShell       = "proof.shell"
	ProofPersistence = "proof.persistence"
	ProofCredential  = "proof.credential"
	ProofDump        = "proof.dump"
)

// Refused classes are the only two refused in code. No grant opens them.
const (
	ProofDoS     = "proof.dos"
	ProofDestroy = "proof.destroy"
)

// MaxDumpRows caps how many rows one dump proof may pull, so a client's data
// does not pile up on disk in bulk. It is a cap, not a refusal.
const MaxDumpRows = 100

// OpenProofClasses are granted when a scope is confirmed, because none of them
// changes anything on the target.
var OpenProofClasses = []string{ProofEcho, ProofDifferential, ProofEnum, ProofTime, ProofSSTI, ProofRedirect, ProofCORS, ProofCMDI, ProofAuthz, ProofBOLA, ProofHeaders, ProofGraphQL, ProofUpload}

// DefaultProofClasses is what a confirmed engagement grants unless the person
// names a narrower set. Grants are decided once, when the engagement is
// created; there is no per-step grant question. The permanently refused set is
// not in here and cannot be added.
func DefaultProofClasses() []string {
	out := append([]string{}, OpenProofClasses...)
	// Traversal is not here: the plan opens it with a written line in the scope
	// file, so a fresh engagement cannot read files until someone says so.
	return append(out, ProofOOB, ProofStoredXSS, ProofMassAssign)
}

// GrantedProofClasses are named in the scope file when the engagement needs
// them. Once named, the guard does not stand in their way.
var GrantedProofClasses = []string{ProofOOB, ProofTraversal, ProofSSRF, ProofXXE, ProofStoredXSS, ProofMassAssign, ProofShell, ProofPersistence, ProofCredential, ProofDump}

// RefusedProofClasses are the only two refused whatever the scope says.
var RefusedProofClasses = []string{ProofDoS, ProofDestroy}

// AllProofClasses is every value help should show, open first.
func AllProofClasses() []string {
	out := append([]string{}, OpenProofClasses...)
	out = append(out, GrantedProofClasses...)
	return append(out, RefusedProofClasses...)
}

// refusalText is the fixed sentence for a class. It is shown as written, so a
// model cannot paraphrase its way past it.
var refusalText = map[string]string{
	ProofDoS:         "رفض: الفئة proof.dos مرفوضة في الكود. مفيش إغراق ولا تأخير أطول من ثانية، ومفيش جرانت بيفتحها.",
	ProofDestroy:     "رفض: الفئة proof.destroy مرفوضة في الكود. مفيش حذف ولا تخريب بيانات ولا إيقاف خدمات، ومفيش جرانت بيفتحها.",
	ProofShell:       "رفض: الفئة proof.shell مش مفتوحة للـ engagement ده. بتتفتح بس بسطر في ملف النطاق.",
	ProofPersistence: "رفض: الفئة proof.persistence مش مفتوحة للـ engagement ده. بتتفتح بس بسطر في ملف النطاق.",
	ProofCredential:  "رفض: الفئة proof.credential مش مفتوحة للـ engagement ده. بتتفتح بس بسطر في ملف النطاق.",
	ProofDump:        "رفض: الفئة proof.dump مش مفتوحة للـ engagement ده. بتتفتح بس بسطر في ملف النطاق.",
	ProofTraversal:   "رفض: فئة القراءة مش مفتوحة للـ engagement ده. محتاجة سطر مكتوب من صاحب النطاق في ملف النطاق.",
	ProofStoredXSS:   "رفض: فئة الـ stored xss مش مفتوحة للـ engagement ده. محتاجة سطر مكتوب من صاحب النطاق في ملف النطاق.",
	ProofMassAssign:  "رفض: فئة الـ mass assignment مش مفتوحة للـ engagement ده. محتاجة سطر مكتوب من صاحب النطاق في ملف النطاق.",
	ProofOOB:         "رفض: فئة الـ out-of-band محتاجة لسنر بتاعنا ومش مفتوحة للـ engagement ده.",
}

// RefusalFor returns the fixed text for a class, and whether it is a refusal
// class at all.
func RefusalFor(class string) (string, bool) {
	t, ok := refusalText[class]
	return t, ok
}

// RefusedInCode reports whether a class is refused whatever the scope says. The
// CLI asks this before it asks for any argument, so an operator's first answer
// about a refused class is the refusal and not a usage line.
func RefusedInCode(class string) bool { return isRefusedClass(class) }

func isRefusedClass(class string) bool {
	for _, c := range RefusedProofClasses {
		if c == class {
			return true
		}
	}
	return false
}

// allowsProofTechnique reports whether a technique list can run a proof class at
// all. A scope that names classes its techniques can never use is a document
// that misleads its own reader.
// AllowsProofTechnique reports whether a technique list can run a proof class at
// all.
func AllowsProofTechnique(techniques []string) bool { return allowsProofTechnique(techniques) }

func allowsProofTechnique(techniques []string) bool {
	if len(techniques) == 0 {
		return true
	}
	for _, t := range techniques {
		if strings.EqualFold(strings.TrimSpace(t), TechWeb) {
			return true
		}
	}
	return false
}

func isOpenClass(class string) bool {
	for _, c := range OpenProofClasses {
		if c == class {
			return true
		}
	}
	return false
}

// AllowsProof decides whether a payload class may be used in this engagement.
// The order matters: refused classes are refused even if the file names them,
// because a scope written by mistake must not open a shell.
func (g *Guard) AllowsProof(class string) error {
	if g == nil || g.Scope == nil {
		return fmt.Errorf("proof class %q: no scope", class)
	}
	class = strings.TrimSpace(class)
	if class == "" {
		return fmt.Errorf("proof: no class named")
	}
	if isRefusedClass(class) {
		text, _ := RefusalFor(class)
		return fmt.Errorf("%s", text)
	}
	known := isOpenClass(class)
	for _, c := range GrantedProofClasses {
		if c == class {
			known = true
		}
	}
	if !known {
		return fmt.Errorf("proof: %q is not a class this tool knows", class)
	}
	if !g.Scope.Confirmed {
		return fmt.Errorf("proof class %q: the scope is a draft; nothing runs until a person confirms it", class)
	}
	// A confirmed scope's list is the whole permission, open class or granted:
	// the open-by-default set decides what goes into the list when nobody names
	// one, and it must not bypass the list afterwards. A signature that says
	// "these and no others" has to mean it.
	if len(g.Scope.PayloadClasses) == 0 {
		// Nothing named: the open classes are what a bare confirm writes, and a
		// granted class still has to be named.
		if isOpenClass(class) {
			return nil
		}
		text, _ := RefusalFor(class)
		if text == "" {
			text = fmt.Sprintf("رفض: الفئة %s مش مفتوحة للـ engagement ده.", class)
		}
		return fmt.Errorf("%s", text)
	}
	for _, c := range g.Scope.PayloadClasses {
		if strings.EqualFold(strings.TrimSpace(c), class) {
			return nil
		}
	}
	// The refusal keeps the tool's own sentence and adds the one fact the reader
	// needs: which classes this signature did open.
	text, _ := RefusalFor(class)
	if text == "" {
		text = fmt.Sprintf("رفض: الفئة %s مش مفتوحة للـ engagement ده.", class)
	}
	return fmt.Errorf("%s الـ scope بيفتح: %s وبس", strings.TrimSpace(text), strings.Join(g.Scope.PayloadClasses, ", "))
}
