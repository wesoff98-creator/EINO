package tui

import "strings"

// A terminal shapes Arabic and applies the bidi algorithm; a PNG drawn rune by
// rune on a monospace grid does neither, so a frame rendered without this turns
// Arabic into something nobody would recognise. This file does the two things a
// terminal does, so a render of an Arabic screen is worth looking at:
//
//  1. joining: each letter takes its isolated, final, initial or medial form
//     depending on its neighbours (Arabic Presentation Forms-B);
//  2. bidi: a line whose first strong character is Arabic is laid out right to
//     left, with Latin and numbers inside it kept left to right.
//
// It is a development aid for renders. The interface itself emits logical order
// and lets the terminal do this, which is why the dumped frame is the honest
// record and the shaped frame is only for pictures.

// forms is the presentation form of each joining Arabic letter, in the order
// isolated, final, initial, medial. A zero means that form does not exist for
// that letter (a right-joining letter has no initial or medial form).
var forms = map[rune][4]rune{
	'\u0621': {0xFE80, 0, 0, 0},                // hamza
	'\u0622': {0xFE81, 0xFE82, 0, 0},           // alef with madda
	'\u0623': {0xFE83, 0xFE84, 0, 0},           // alef with hamza above
	'\u0624': {0xFE85, 0xFE86, 0, 0},           // waw with hamza
	'\u0625': {0xFE87, 0xFE88, 0, 0},           // alef with hamza below
	'\u0626': {0xFE89, 0xFE8A, 0xFE8B, 0xFE8C}, // yeh with hamza
	'\u0627': {0xFE8D, 0xFE8E, 0, 0},           // alef
	'\u0628': {0xFE8F, 0xFE90, 0xFE91, 0xFE92}, // beh
	'\u0629': {0xFE93, 0xFE94, 0, 0},           // teh marbuta
	'\u062A': {0xFE95, 0xFE96, 0xFE97, 0xFE98}, // teh
	'\u062B': {0xFE99, 0xFE9A, 0xFE9B, 0xFE9C}, // theh
	'\u062C': {0xFE9D, 0xFE9E, 0xFE9F, 0xFEA0}, // jeem
	'\u062D': {0xFEA1, 0xFEA2, 0xFEA3, 0xFEA4}, // hah
	'\u062E': {0xFEA5, 0xFEA6, 0xFEA7, 0xFEA8}, // khah
	'\u062F': {0xFEA9, 0xFEAA, 0, 0},           // dal
	'\u0630': {0xFEAB, 0xFEAC, 0, 0},           // thal
	'\u0631': {0xFEAD, 0xFEAE, 0, 0},           // reh
	'\u0632': {0xFEAF, 0xFEB0, 0, 0},           // zain
	'\u0633': {0xFEB1, 0xFEB2, 0xFEB3, 0xFEB4}, // seen
	'\u0634': {0xFEB5, 0xFEB6, 0xFEB7, 0xFEB8}, // sheen
	'\u0635': {0xFEB9, 0xFEBA, 0xFEBB, 0xFEBC}, // sad
	'\u0636': {0xFEBD, 0xFEBE, 0xFEBF, 0xFEC0}, // dad
	'\u0637': {0xFEC1, 0xFEC2, 0xFEC3, 0xFEC4}, // tah
	'\u0638': {0xFEC5, 0xFEC6, 0xFEC7, 0xFEC8}, // zah
	'\u0639': {0xFEC9, 0xFECA, 0xFECB, 0xFECC}, // ain
	'\u063A': {0xFECD, 0xFECE, 0xFECF, 0xFED0}, // ghain
	'\u0640': {0x0640, 0x0640, 0x0640, 0x0640}, // tatweel joins
	'\u0641': {0xFED1, 0xFED2, 0xFED3, 0xFED4}, // feh
	'\u0642': {0xFED5, 0xFED6, 0xFED7, 0xFED8}, // qaf
	'\u0643': {0xFED9, 0xFEDA, 0xFEDB, 0xFEDC}, // kaf
	'\u0644': {0xFEDD, 0xFEDE, 0xFEDF, 0xFEE0}, // lam
	'\u0645': {0xFEE1, 0xFEE2, 0xFEE3, 0xFEE4}, // meem
	'\u0646': {0xFEE5, 0xFEE6, 0xFEE7, 0xFEE8}, // noon
	'\u0647': {0xFEE9, 0xFEEA, 0xFEEB, 0xFEEC}, // heh
	'\u0648': {0xFEED, 0xFEEE, 0, 0},           // waw
	'\u0649': {0xFEEF, 0xFEF0, 0, 0},           // alef maksura
	'\u064A': {0xFEF1, 0xFEF2, 0xFEF3, 0xFEF4}, // yeh
}

// dual reports whether a letter joins to the following letter as well as the
// one before it. Only these take initial and medial forms.
func dual(r rune) bool {
	f, ok := forms[r]
	return ok && f[2] != 0
}

func isArabic(r rune) bool {
	return (r >= 0x0600 && r <= 0x06FF) || (r >= 0xFB50 && r <= 0xFDFF) || (r >= 0xFE70 && r <= 0xFEFF)
}

// join replaces each Arabic letter with its positional form. Diacritics and
// anything that is not a joining letter pass through untouched and do not break
// the join, which is what a shaper does for the text this interface prints.
func join(rs []rune) []rune {
	out := make([]rune, len(rs))
	for i, r := range rs {
		f, ok := forms[r]
		if !ok {
			out[i] = r
			continue
		}
		prevJoins := false
		for j := i - 1; j >= 0; j-- {
			if rs[j] >= 0x064B && rs[j] <= 0x065F { // a diacritic is transparent
				continue
			}
			prevJoins = dual(rs[j]) || forms[rs[j]][1] != 0
			prevJoins = dual(rs[j])
			break
		}
		nextJoins := false
		for j := i + 1; j < len(rs); j++ {
			if rs[j] >= 0x064B && rs[j] <= 0x065F {
				continue
			}
			nextJoins = forms[rs[j]][1] != 0 || dual(rs[j])
			break
		}
		switch {
		case prevJoins && nextJoins && f[3] != 0:
			out[i] = f[3]
		case prevJoins && f[1] != 0:
			out[i] = f[1]
		case nextJoins && f[2] != 0:
			out[i] = f[2]
		default:
			out[i] = f[0]
		}
	}
	return out
}

// ShapeLine returns a line in the visual order an LTR drawing engine needs: the
// Arabic runs joined and reversed, Latin and digits kept as they are. It does
// not replace a terminal's own bidi; it stands in for it in a PNG.
func ShapeLine(line string) string {
	rs := []rune(line)
	if !hasArabic(rs) {
		return line
	}
	// Base direction: the first strong character decides, as the bidi
	// algorithm's paragraph rule does.
	baseRTL := false
	for _, r := range rs {
		if isArabic(r) {
			baseRTL = true
			break
		}
		if (r >= 'A' && r <= 'Z') || (r >= 'a' && r <= 'z') {
			break
		}
	}
	// Split into runs of RTL and LTR, then order the runs.
	type run struct {
		rtl  bool
		text []rune
	}
	var runs []run
	cur := run{rtl: isArabic(rs[0]), text: nil}
	for _, r := range rs {
		dir := isArabic(r)
		if dir != cur.rtl && len(cur.text) > 0 {
			runs = append(runs, cur)
			cur = run{rtl: dir}
		}
		cur.text = append(cur.text, r)
	}
	runs = append(runs, cur)

	// Visual order for an RTL line is the reverse of the logical run order; an
	// LTR line keeps its runs and only reverses the Arabic inside them.
	if baseRTL {
		for i, j := 0, len(runs)-1; i < j; i, j = i+1, j-1 {
			runs[i], runs[j] = runs[j], runs[i]
		}
	}
	var out []rune
	for _, r := range runs {
		if r.rtl {
			shaped := join(r.text)
			for i := len(shaped) - 1; i >= 0; i-- {
				out = append(out, shaped[i])
			}
			continue
		}
		out = append(out, r.text...)
	}
	return string(out)
}

func hasArabic(rs []rune) bool {
	for _, r := range rs {
		if isArabic(r) {
			return true
		}
	}
	return false
}

// ShapeFrame is ShapeLine over a whole frame, which is what a renderer draws.
func ShapeFrame(frame string) string {
	lines := strings.Split(frame, "\n")
	for i, l := range lines {
		lines[i] = ShapeLine(l)
	}
	return strings.Join(lines, "\n")
}
