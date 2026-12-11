package main

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/wesoff98-creator/eino/internal/config"
	"github.com/wesoff98-creator/eino/internal/sec"
)

// secCmd is the `eino sec` family. Every subcommand works on one engagement
// directory, which defaults to the most recently used one.
func secCmd(args []string) {
	if len(args) == 0 {
		secUsage()
		die(2, "eino sec: no subcommand given")
	}
	sub := args[0]
	rest := args[1:]
	switch sub {
	case "init":
		secInit(rest)
	case "show":
		secShow(rest)
	case "check":
		secCheck(rest)
	case "doctor":
		secDoctor(rest)
	case "findings":
		secFindings(rest)
	case "import":
		secImport(rest)
	case "confirm":
		secConfirm(rest)
	case "verify":
		secVerify(rest)
	case "proof":
		secProof(rest)
	case "params":
		secParams(rest)
	case "crawl":
		secCrawl(rest)
	case "note":
		secNote(rest)
	case "resume":
		secResume(rest)
	case "coverage":
		secCoverage(rest)
	case "report":
		secReport(rest)
	case "anchor":
		secAnchor(rest)
	case "backup":
		secBackup(rest)
	case "restore":
		secRestore(rest)
	case "canary":
		secCanary(rest)
	case "retest":
		secRetest(rest)
	case "bench":
		secBench(rest)
	case "ui":
		secUI(rest)
	case "session":
		secSession(rest)

	case "help", "--help", "-h":
		secUsage()
	default:
		secUsage()
		die(2, fmt.Sprintf("eino sec: unknown subcommand %q", sub))
	}
}

func secUsage() {
	fmt.Print(`eino sec — authorized security testing

  eino sec init      --engagement NAME [--dir PATH]     create an unconfirmed scope file
  eino sec import    URL | --file PATH [--dir PATH]     read a program page into a draft
  eino sec confirm   [--dir PATH] --by NAME             review a draft and authorize it
  eino sec show      [--dir PATH]                       the engagement, its plan and its audit head
  eino sec check     TARGET [--technique T] [--dir P]   ask the guard about one target
  eino sec doctor    [--dir PATH]                       check the scope, the authorization and the log
  eino sec params    --url URL [--dir PATH]              read a page for the inputs a proof can inject into
  eino sec crawl     --url URL [--max-pages N] [--max-depth N]   follow a page's links and record what each one offers
  eino sec note      --text "..." [--target H] [--service S]     write an analyst note into the audit chain
  eino sec resume    [--dir PATH] [--write] [--json]             where the campaign stands, and the step after the last one
  eino sec ui        [--screen run|finding] [--render WxH]     the console screens
  eino sec session   add --name N --header 'H: v' --self ID --out PATH   write a session file for the classes
  eino sec proof     --url URL --param P --class CLASS [--value V] [--dir PATH]  prove a web finding by effect
  eino sec coverage  [--dir PATH] [--json]              what was tested, with what numbers, and what was not and why
  eino sec verify    [--dir PATH]                       verify the authorization record and the audit chain
  eino sec verify    --id F-xxxx | --all [--dir PATH]    and replay those findings (GET only)
  eino sec findings  [--dir PATH] [--min-severity S]    what the engagement has found, with its evidence
  eino sec retest    [F-xxxx] [--dir PATH] [--json]      replay a finding's own request and classify what came back
  eino sec anchor    write|show|verify [--expect "..."]  the chain head kept outside the engagement
  eino sec canary    plant|cleanup --url URL --param P   the one write this tool makes on a target, and its audit line
  eino sec backup    [--dir PATH] [--out FILE]           one bundle of an engagement, hashed and checked
  eino sec restore   --from FILE [--into PATH] [--force] land a bundle and check what landed
  eino sec bench     run --set FILE | score --set FILE    measure the tools against known answers
  eino sec report    [--dir PATH] [--json]              write the engagement report (markdown + json)

Nothing runs without a confirmed scope and an authorization record. The guard
refuses anything outside the scope, and every refusal is written to runs.jsonl.

Run a session in the security profile with:
  eino run --profile security --scope PATH "what you want to do"
  eino chat --profile security --scope PATH
`)
}

// nowFlag is the clock override. A campaign spans days and a demo cannot wait
// for one, so the clock the tool reads can be set: it changes nothing on disk,
// every record still carries the time it was written with.
func nowFlag(fs *flag.FlagSet) *string {
	return fs.String("now", "", "the clock the tool reads, as RFC3339 (for tests and demos; it changes nothing on disk)")
}

// applyNow points the engagement and its guard at the given clock.
func applyNow(eng *sec.Eng, raw string) {
	if strings.TrimSpace(raw) == "" {
		return
	}
	t, err := time.Parse(time.RFC3339, raw)
	if err != nil {
		die(2, "eino: --now: "+err.Error())
	}
	f := func() time.Time { return t }
	eng.Now = f
	eng.Guard.Now = f
	if eng.Audit != nil {
		eng.Audit.Now = f
	}
}

// scopeDirFlag registers the --dir flag shared by the sec subcommands.
func scopeDirFlag(fs *flag.FlagSet) *string {
	return fs.String("dir", "", "engagement directory (default: the most recent one)")
}

// resolveDir finds the engagement directory: the flag, then the config's
// scope_path, then the most recent engagement under the EINO home.
//
// It always says which engagement it used, on stdout. A guard that answers a
// bare `sec check` with silence is worse than one that answers wrongly: silence
// reads as "allowed".
func resolveDir(flagDir string) (string, error) {
	if flagDir != "" {
		d, err := absDir(flagDir)
		if err != nil {
			return "", fmt.Errorf("%v\n%s", err, engagementList())
		}
		return d, nil
	}
	cfg := loadConfig("")
	if cfg.ScopePath != "" {
		d, err := absDir(cfg.ScopePath)
		if err != nil {
			return "", fmt.Errorf("scope_path in config.json is %q: %v\n%s", cfg.ScopePath, err, engagementList())
		}
		fmt.Printf("using engagement: %s (from scope_path in config.json)\n", d)
		return d, nil
	}
	// Standing in the engagement directory is the natural thing to do, so a
	// scope.json in the current directory is the engagement.
	if wd, err := os.Getwd(); err == nil {
		if _, err := os.Stat(sec.ScopePathFor(wd)); err == nil {
			fmt.Printf("using engagement: %s (scope.json in the current directory)\n", wd)
			return wd, nil
		}
		if _, err := os.Stat(filepath.Join(wd, "scope.draft.json")); err == nil {
			fmt.Printf("using engagement: %s (draft in the current directory)\n", wd)
			return wd, nil
		}
	}
	home := config.Home()
	root := filepath.Join(home, "sec")
	d, err := sec.LatestEngagement(home)
	if err != nil {
		return "", fmt.Errorf("no --dir given and no engagement found under %s\n"+
			"pass one explicitly: --dir PATH\n%s", root, engagementList())
	}
	fmt.Printf("using engagement: %s (most recent under %s; pass --dir to pick another)\n", d, root)
	return d, nil
}

// engagementList names what exists, so a failure tells the person what to pass
// instead of only what went wrong.
func engagementList() string {
	root := filepath.Join(config.Home(), "sec")
	entries, err := os.ReadDir(root)
	if err != nil {
		return "no engagements exist yet: eino sec init --engagement \"NAME\" creates one"
	}
	var lines []string
	for _, e := range entries {
		if !e.IsDir() {
			continue
		}
		p := filepath.Join(root, e.Name())
		if _, err := os.Stat(sec.ScopePathFor(p)); err == nil {
			lines = append(lines, "  "+p)
			continue
		}
		if _, err := os.Stat(filepath.Join(p, "scope.draft.json")); err == nil {
			lines = append(lines, "  "+p+"   (draft only)")
		}
	}
	if len(lines) == 0 {
		return "no engagements exist yet under " + root + ": eino sec init --engagement \"NAME\" creates one"
	}
	sort.Strings(lines)
	return "engagements found under " + root + ":\n" + strings.Join(lines, "\n")
}

// die prints one line and exits non-zero. It prints to stdout, not stderr: a
// guard's refusal is the answer, not a diagnostic, and a terminal that is not
// showing stderr (proot, a pipe, a wrapper) must not be able to turn a refusal
// into an empty screen. Printing to both streams showed the line twice on a
// normal terminal, which is its own kind of wrong.
func die(code int, msg string) {
	// Every CLI failure passes through here, so the plural rule holds for
	// errors too: "3 line(s) did not parse" is not a sentence.
	fmt.Println(sec.Pluralize(strings.TrimRight(msg, "\n")))
	os.Exit(code)
}

func absDir(p string) (string, error) {
	abs, err := filepath.Abs(p)
	if err != nil {
		return "", err
	}
	info, err := os.Stat(abs)
	if err != nil {
		return "", fmt.Errorf("no engagement at %s: %v", abs, err)
	}
	if !info.IsDir() {
		if filepath.Base(abs) == "scope.json" {
			return filepath.Dir(abs), nil
		}
		return "", fmt.Errorf("%s is a file; give the engagement directory or its scope.json", abs)
	}
	return abs, nil
}

func secInit(args []string) {
	fs := flag.NewFlagSet("eino sec init", flag.ExitOnError)
	name := fs.String("engagement", "", "engagement name, e.g. \"HTB Box: Active\"")
	dir := scopeDirFlag(fs)
	targets := fs.String("targets", "", "comma separated targets to start from")
	techniques := fs.String("techniques", "", "comma separated techniques (default all four)")
	days := fs.Int("days", 14, "how many days the window lasts")
	deny := fs.String("deny", "", "comma separated targets to refuse even inside the scope")
	maxPerDay := fs.Int("max-requests-per-day", 0, "cap on requests per local day (0 means no cap)")
	classes := fs.String("classes", "", "comma separated proof classes this engagement may run; the default is every class that is not refused in code")
	allClasses := fs.Bool("all-classes", false, "open every class that is not refused in code, the same list a bare confirm writes")
	fs.Parse(args)
	if strings.TrimSpace(*name) == "" {
		die(2, `eino sec init: give the engagement a name, e.g. --engagement "HTB Box: Active"`)
	}
	now := time.Now()
	target := *dir
	if target == "" {
		target = sec.EngagementDir(config.Home(), *name)
	}
	if err := os.MkdirAll(target, 0o700); err != nil {
		die(1, "eino sec init: "+err.Error())
	}
	sc := sec.TemplateScope(*name, now)
	sc.EndsAt = now.AddDate(0, 0, *days).Format("2006-01-02")
	sc.MaxRequestsPerDay = *maxPerDay
	if strings.TrimSpace(*targets) != "" {
		for _, t := range strings.Split(*targets, ",") {
			if t = strings.TrimSpace(t); t != "" {
				sc.Targets = append(sc.Targets, t)
			}
		}
	}
	if strings.TrimSpace(*deny) != "" {
		for _, t := range strings.Split(*deny, ",") {
			if t = strings.TrimSpace(t); t != "" {
				sc.Deny = append(sc.Deny, t)
			}
		}
	}
	if strings.TrimSpace(*techniques) != "" {
		sc.Techniques = nil
		for _, t := range strings.Split(*techniques, ",") {
			if t = strings.TrimSpace(t); t != "" {
				sc.Techniques = append(sc.Techniques, t)
			}
		}
	}
	// Narrowing the widest thing a signature can do is a flag, not a text edit.
	if *classes != "" && *allClasses {
		die(2, "eino sec init: --classes and --all-classes are opposites; give one")
	}
	if *classes != "" {
		list, cerr := sec.ParseClassList(*classes)
		if cerr != nil {
			die(2, "eino sec init: "+cerr.Error())
		}
		sc.PayloadClasses = list
	}
	if *allClasses {
		sc.PayloadClasses = sec.DefaultProofClasses()
	}
	path := sec.ScopePathFor(target)
	if _, err := os.Stat(path); err == nil {
		fmt.Fprintf(os.Stderr, "eino sec init: %s already exists; not overwriting it\n", path)
		os.Exit(1)
	}
	b, _ := json.MarshalIndent(sc, "", "  ")
	if err := os.WriteFile(path, append(b, '\n'), 0o600); err != nil {
		die(1, "eino sec init: "+err.Error())
	}
	if len(sc.PayloadClasses) > 0 {
		fmt.Printf("wrote %s (draft: nothing runs until it is confirmed)\n", path)
		fmt.Printf("classes this draft names (%d): %s\n\n", len(sc.PayloadClasses), strings.Join(sc.PayloadClasses, ", "))
	} else {
		fmt.Printf("wrote %s (draft: nothing runs until it is confirmed)\n", path)
		if !sec.AllowsProofTechnique(sc.Techniques) {
			fmt.Printf("classes: none, and none can run: the techniques do not include web, so no proof class applies\n\n")
		} else {
			fmt.Printf("classes: none named yet, so confirming opens all %s that are not refused in code; narrow it with --classes at init or at confirm\n\n",
				sec.Plural(len(sec.DefaultProofClasses()), "class", "classes"))
		}
	}
	fmt.Println("next:")
	// No hand editing: everything the draft needs has a flag or a default, and
	// the confirm step is where a person puts their name on it.
	fmt.Printf("  1. add a target with --targets, or edit %s if this draft is wrong\n", path)
	fmt.Printf("  2. eino sec confirm --dir %s --by \"who said yes\" --yes\n", target)
	fmt.Printf("  3. eino run --profile security --scope %s \"...\"\n", target)
}

func secShow(args []string) {
	fs := flag.NewFlagSet("eino sec show", flag.ExitOnError)
	dir := scopeDirFlag(fs)
	fs.Parse(args)
	d, err := resolveDir(*dir)
	if err != nil {
		die(1, "eino sec show: "+err.Error())
	}
	g, err := sec.Load(sec.ScopePathFor(d))
	if err != nil {
		// A draft still deserves a look.
		if draft, derr := sec.LoadDraft(filepath.Join(d, "scope.draft.json")); derr == nil {
			fmt.Printf("draft only: %s\n", filepath.Join(d, "scope.draft.json"))
			fmt.Printf("source: %s (%s), imported %s\n", draft.Source, draft.SourceKind, draft.ImportedAt)
			fmt.Printf("targets: %s\n", strings.Join(draft.Scope.Targets, ", "))
			if len(draft.Excluded) > 0 {
				fmt.Printf("excluded by the page: %s\n", strings.Join(draft.Excluded, ", "))
			}
			fmt.Printf("\nnot usable yet: %v\n", err)
			return
		}
		die(1, "eino sec show: "+err.Error())
	}
	fmt.Print(g.Summary())
	if auths, _ := sec.AuthzHistory(sec.AuthzPathFor(d)); len(auths) > 0 {
		fmt.Printf("authorization records: %d\n", len(auths))
	}
	au, err := sec.OpenAudit(sec.AuditPathFor(d))
	if err != nil {
		fmt.Printf("audit chain: BROKEN — %v\n", err)
	} else {
		fmt.Printf("audit: %d records, head %s\n", au.Count(), au.LastHash())
		if verr := au.Verify(); verr != nil {
			fmt.Printf("audit chain: BROKEN — %v\n", verr)
		} else {
			fmt.Println("audit chain: intact")
		}
		au.Close()
	}
	if p, err := sec.LoadPlan(sec.PlanPathFor(d)); err == nil {
		fmt.Printf("\n%s", p.Text())
		fmt.Printf("approved: %v by %s at %s\n", p.Approved, p.ApprovedBy, p.ApprovedAt)
	}
}

// secCheck is the guard's command line face: the same check the tools use.
func secCheck(args []string) {
	// The target comes first here, so flags are read wherever they appear:
	// `sec check 10.0.0.5 --dir X` has to mean the same as the other order.
	var dirFlag, techniqueFlag string
	var positional []string
	for i := 0; i < len(args); i++ {
		a := args[i]
		switch {
		case a == "--dir" || a == "-dir":
			i++
			if i < len(args) {
				dirFlag = args[i]
			}
		case strings.HasPrefix(a, "--dir="):
			dirFlag = strings.TrimPrefix(a, "--dir=")
		case a == "--technique" || a == "-technique":
			i++
			if i < len(args) {
				techniqueFlag = args[i]
			}
		case strings.HasPrefix(a, "--technique="):
			techniqueFlag = strings.TrimPrefix(a, "--technique=")
		case a == "-h" || a == "--help":
			die(0, "usage: eino sec check TARGET [--technique recon|enum|vuln|web] [--dir PATH]")
		default:
			positional = append(positional, a)
		}
	}
	if len(positional) == 0 {
		die(2, "eino sec check: give a target, e.g. eino sec check 10.0.0.5")
	}
	technique := &techniqueFlag
	if *technique == "" {
		t := "enum"
		technique = &t
	}
	d, err := resolveDir(dirFlag)
	if err != nil {
		die(1, "eino sec check: "+err.Error())
	}
	eng, err := sec.OpenEng(d)
	if err != nil {
		var r *sec.Refusal
		if errors.As(err, &r) {
			fmt.Printf("%s: refused\n\n%s\n", positional[0], r.JSON())
			os.Exit(1)
		}
		if dr := sec.DraftAt(d); dr != nil {
			fmt.Printf("%s: refused\n\n%s\n", positional[0], dr.JSON())
			os.Exit(1)
		}
		die(1, "eino sec check: "+err.Error())
	}
	defer eng.Close()
	target := positional[0]
	t, err := eng.Check(*technique, target)
	if err != nil {
		var r *sec.Refusal
		fmt.Printf("%s: refused\n\n", target)
		if e, ok := err.(*sec.Refusal); ok {
			r = e
		}
		if r != nil {
			fmt.Println(r.JSON())
		} else {
			fmt.Println(err.Error())
		}
		fmt.Printf("\nlogged to %s\n", sec.AuditPathFor(d))
		os.Exit(1)
	}
	fmt.Printf("%s: allowed for %s\n", t.String(), *technique)
	if len(t.Addrs) > 0 {
		var addrs []string
		for _, a := range t.Addrs {
			addrs = append(addrs, a.String())
		}
		fmt.Printf("resolved to: %s\n", strings.Join(addrs, ", "))
	}
	fmt.Printf("window: %s (%s)\n", eng.Guard.Scope.EndsAt, eng.Guard.State())
}

func secDoctor(args []string) {
	fs := flag.NewFlagSet("eino sec doctor", flag.ExitOnError)
	dir := scopeDirFlag(fs)
	fs.Parse(args)
	d, err := resolveDir(*dir)
	if err != nil {
		die(1, "eino sec doctor: "+err.Error())
	}
	fmt.Printf("engagement: %s\n\n", d)
	ok := true
	report := func(name string, good bool, detail string) {
		mark := "ok"
		if !good {
			mark = "FAIL"
			ok = false
		}
		fmt.Printf("  %-22s %s  %s\n", name, mark, detail)
	}

	sc, lerr := sec.Load(sec.ScopePathFor(d))
	if lerr != nil {
		report("scope", false, lerr.Error())
	} else {
		report("scope", true, sc.Scope.Engagement+" · "+strings.Join(sc.Scope.Targets, ", "))
		report("window", sc.State() == "open", sc.Scope.StartsAt+" → "+sc.Scope.EndsAt+" ("+sc.State()+")")
		a := sc.Scope.Authorization
		signed, _ := time.Parse(time.RFC3339, a.SignedAt)
		age := int(time.Since(signed).Hours() / 24)
		report("authorization", age <= 90, fmt.Sprintf("%s, %s, %d days old", a.AuthorizedBy, a.Method, age))
		// The chain is the tamper-evidence: every record's digest, in order,
		// with the scope naming the one in force.
		if recs, cerr := sec.VerifyAuthzChain(d); cerr != nil {
			report("authorization chain", false, cerr.Error())
		} else {
			report("authorization chain", true, fmt.Sprintf("%s, the scope names record %d", sec.Plural(len(recs), "record", "records"), recs[len(recs)-1].Seq))
		}
		report("techniques", len(sc.Scope.Techniques) > 0, strings.Join(sc.Scope.Techniques, ", "))
	}

	au, aerr := sec.OpenAudit(sec.AuditPathFor(d))
	if aerr != nil {
		report("audit log", false, aerr.Error())
	} else {
		verr := au.Verify()
		report("audit log", verr == nil, fmt.Sprintf("%d records, head %s", au.Count(), au.LastHash()))
		if verr != nil {
			report("audit chain", false, verr.Error())
		}
		au.Close()
	}

	// A name on PATH is not the tool: this host has a python `httpx` that is
	// not the scanner, and running the wrong binary with scanner arguments is
	// how a scan "fails" for a reason nobody can see.
	for _, t := range []struct {
		bin, flag, marker string
	}{
		{"nmap", "--version", "Nmap version"},
		{"nuclei", "-version", "Nuclei"},
		{"httpx", "-version", "projectdiscovery"},
		{"ffuf", "-V", "ffuf version"},
	} {
		path, ok, detail := probeTool(t.bin, t.flag, t.marker)
		// These are phase 2 tools, so their absence is information, not a
		// failure: doctor must not fail on a host that is only doing phase 1.
		switch {
		case ok:
			fmt.Printf("  %-22s %s  %s\n", t.bin, "ok", path)
		case path != "":
			fmt.Printf("  %-22s %s  %s\n", t.bin, "wrong", "the "+path+" on PATH is not the scanner ("+detail+")")
		default:
			fmt.Printf("  %-22s %s  %s\n", t.bin, "missing", "phase 2 tool; the wrappers exist, the tool is not installed")
		}
	}
	// Version detection needs the NSE script engine, and a static nmap build
	// does not ship it. Finding that out here is cheaper than finding it out
	// in the middle of a scan, where a failure can look like an empty result.
	if _, haveNmap, _ := probeTool("nmap", "--version", "Nmap version"); haveNmap {
		r := &sec.Runner{}
		if perr := r.ProbeNSE(context.Background()); perr != nil {
			fmt.Printf("  %-22s %s  %s\n", "nmap version scan", "off",
				"version detection is unavailable, so scans run without -sV and say so: "+perr.Error())
		} else {
			fmt.Printf("  %-22s %s  %s\n", "nmap version scan", "ok", "-sV works; service versions will be reported")
		}
	}

	if !ok {
		os.Exit(1)
	}
}

// probeTool runs the tool's own version flag and looks for the marker its
// output always carries. A program that answers with something else is a
// different program with the same name.
func probeTool(bin, flag, marker string) (string, bool, string) {
	path, err := exec.LookPath(bin)
	if err != nil {
		return "", false, ""
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, path, flag).CombinedOutput()
	text := string(out)
	if err != nil && text == "" {
		return path, false, err.Error()
	}
	if strings.Contains(text, marker) {
		return path, true, ""
	}
	return path, false, firstLineOf(text)
}

func firstLineOf(s string) string {
	if i := strings.IndexByte(s, '\n'); i > 0 {
		return s[:i]
	}
	if len(s) > 120 {
		return s[:120]
	}
	return s
}

// flagsFirst reorders an argument list so every flag and its value come before
// the positional arguments. Go's flag package stops at the first positional, so
// "sec import URL --dir eng" would silently ignore --dir and write the draft
// somewhere else, and the usage line in the help documents exactly that shape.
// It asks the flag set whether a flag takes a value, so a boolean flag such as
// --json does not swallow the positional that follows it.
func flagsFirst(fs *flag.FlagSet, args []string) []string {
	var flags, pos []string
	for i := 0; i < len(args); i++ {
		a := args[i]
		if a == "--" {
			pos = append(pos, args[i+1:]...)
			break
		}
		if !strings.HasPrefix(a, "-") {
			pos = append(pos, a)
			continue
		}
		flags = append(flags, a)
		name := strings.TrimLeft(a, "-")
		if strings.Contains(name, "=") {
			continue
		}
		fl := fs.Lookup(name)
		if fl == nil {
			continue
		}
		if bf, ok := fl.Value.(interface{ IsBoolFlag() bool }); ok && bf.IsBoolFlag() {
			continue
		}
		if i+1 < len(args) {
			flags = append(flags, args[i+1])
			i++
		}
	}
	return append(flags, pos...)
}

func secImport(args []string) {
	fs := flag.NewFlagSet("eino sec import", flag.ExitOnError)
	dir := scopeDirFlag(fs)
	file := fs.String("file", "", "read a saved page instead of fetching a URL")
	force := fs.Bool("force", false, "replace a draft that is already in this engagement")
	fs.Parse(flagsFirst(fs, args))
	target := *dir
	if target == "" {
		target = sec.EngagementDir(config.Home(), "imported")
	}
	target, err := filepath.Abs(target)
	if err != nil {
		die(1, "eino sec import: "+err.Error())
	}
	now := time.Now()
	var draft *sec.Draft
	if *file != "" {
		b, err := os.ReadFile(*file)
		if err != nil {
			die(1, "eino sec import: "+err.Error())
		}
		draft = sec.ImportFromText(string(b), *file, "file", now)
	} else {
		if fs.NArg() == 0 {
			die(2, "eino sec import: give a program URL or --file PATH")
		}
		draft, err = sec.ImportFromURL(fs.Arg(0), now)
		if err != nil {
			die(1, "eino sec import: "+err.Error())
		}
	}
	// An import must not quietly replace the draft of an engagement that already
	// has one: the imported draft knows nothing about the targets, window and
	// techniques that were set up by hand, and confirming it would authorize an
	// empty scope.
	if !*force {
		for _, existing := range []string{filepath.Join(target, "scope.draft.json"), filepath.Join(target, "scope.json")} {
			if _, serr := os.Stat(existing); serr == nil {
				die(1, fmt.Sprintf("eino sec import: %s already exists; this engagement has its own draft, and replacing it would drop its targets. Pass --force to replace it", existing))
			}
		}
	}
	path, err := sec.SaveDraft(target, draft)
	if err != nil {
		die(1, "eino sec import: "+err.Error())
	}
	fmt.Printf("draft written to %s\n\n", path)
	fmt.Printf("source: %s\n", draft.Source)
	fmt.Printf("in scope (%d): %s\n", len(draft.Scope.Targets), strings.Join(draft.Scope.Targets, ", "))
	if len(draft.Excluded) > 0 {
		fmt.Printf("excluded by the page: %s\n", strings.Join(draft.Excluded, ", "))
	}
	if len(draft.Scope.Ambiguous) > 0 {
		fmt.Printf("ambiguous, refused until you write them out:\n")
		for _, a := range draft.Scope.Ambiguous {
			fmt.Printf("  - %s\n", a)
		}
	}
	if draft.Scope.MaxRate > 0 {
		fmt.Printf("rate limit read from the page: %d requests/second\n", draft.Scope.MaxRate)
	}
	for _, r := range draft.Rules {
		mark := "note"
		if r.Blocking {
			mark = "BLOCKING"
		}
		fmt.Printf("  [%s] %s\n", mark, r.Text)
	}
	for _, u := range draft.Uninterpreted {
		fmt.Printf("  [unread] %s\n", u)
	}
	fmt.Printf("\nthis is a draft. Nothing runs until: eino sec confirm --dir %s --by \"who said yes\"\n", target)
}

func secConfirm(args []string) {
	fs := flag.NewFlagSet("eino sec confirm", flag.ExitOnError)
	dir := scopeDirFlag(fs)
	by := fs.String("by", "", "who authorized the test")
	org := fs.String("org", "", "organization, optional")
	method := fs.String("method", "typed", "typed or signed-document")
	signedAt := fs.String("signed-at", "", "when the authorization was given (RFC3339); default now")
	doc := fs.String("doc", "", "path to the signed document, if there is one")
	yes := fs.Bool("yes", false, "confirm without the typed yes (only for scripted setup that a person already reviewed)")
	maxPerDay := fs.Int("max-requests-per-day", -1, "set the per-day request cap and re-sign the scope (-1 leaves it alone)")
	canaryWrite := fs.Bool("canary-write", false, "grant the one write this tool makes on a target: a canary file for the traversal proof")
	classes := fs.String("classes", "", "comma separated proof classes the signature opens, instead of every class that is not refused in code")
	allClasses := fs.Bool("all-classes", false, "sign for every class that is not refused in code, the same list a bare confirm writes")
	fs.Parse(args)
	d, err := resolveDir(*dir)
	if err != nil {
		die(1, "eino sec confirm: "+err.Error())
	}
	draftPath := filepath.Join(d, "scope.draft.json")
	draft, derr := sec.LoadDraft(draftPath)
	if derr != nil {
		// Confirm a hand-written scope file in place. It is a Scope, not a
		// Draft: unmarshalling it into a Draft would silently produce an empty
		// scope, which is how a confirm could "succeed" on nothing.
		sc, err := sec.LoadScopeFile(sec.ScopePathFor(d))
		if err != nil {
			fmt.Fprintf(os.Stderr, "eino sec confirm: nothing to confirm at %s\n", d)
			os.Exit(1)
		}
		draft = &sec.Draft{Scope: *sc, Source: sec.ScopePathFor(d), SourceKind: "file"}
	}
	if *classes != "" && *allClasses {
		die(2, "eino sec confirm: --classes and --all-classes are opposites; give one")
	}
	if *classes != "" {
		// Narrowing at the moment of signing, which is when a person is
		// actually thinking about what they are authorising.
		list, cerr := sec.ParseClassList(*classes)
		if cerr != nil {
			die(2, "eino sec confirm: "+cerr.Error())
		}
		draft.Scope.PayloadClasses = list
	}
	if *allClasses {
		draft.Scope.PayloadClasses = sec.DefaultProofClasses()
	}
	if *maxPerDay >= 0 {
		// The cap is inside the scope hash, so raising it is a scope change: the
		// draft is updated here and the confirm below re-signs it, which appends
		// a record to the authorization chain with both hashes.
		draft.Scope.MaxRequestsPerDay = *maxPerDay
	}
	if *canaryWrite {
		// A capability inside the scope hash, so granting it is a scope change and
		// the signature below says it was granted, by whom, when.
		draft.Scope.CanaryWrite = true
	}
	// The summary is built first and written in one call. One write means a
	// closed pipe (`| head -3`) either takes the whole block or fails whole,
	// and a failed write can never stop the authorization below from being
	// recorded: the record is the point, the printout is the receipt.
	var sum strings.Builder
	fmt.Fprintf(&sum, "engagement: %s\n", draft.Scope.Engagement)
	fmt.Fprintf(&sum, "targets (%d): %s\n", len(draft.Scope.Targets), strings.Join(draft.Scope.Targets, ", "))
	fmt.Fprintf(&sum, "techniques: %s\n", strings.Join(draft.Scope.Techniques, ", "))
	fmt.Fprintf(&sum, "window: %s → %s\n", draft.Scope.StartsAt, draft.Scope.EndsAt)
	if draft.Scope.MaxRequestsPerDay > 0 {
		fmt.Fprintf(&sum, "max requests per day: %d\n", draft.Scope.MaxRequestsPerDay)
	}
	if draft.Scope.CanaryWrite {
		fmt.Fprintf(&sum, "canary write: GRANTED (the tool may plant one canary file on the target for the traversal proof)\n")
	} else {
		fmt.Fprintf(&sum, "canary write: not granted\n")
	}
	if draft.Scope.Ports != "" {
		fmt.Fprintf(&sum, "ports: %s\n", draft.Scope.Ports)
	}
	if len(draft.Scope.PayloadClasses) > 0 {
		fmt.Fprintf(&sum, "payload classes (%d): %s\nthe signature opens these and no others\n",
			len(draft.Scope.PayloadClasses), strings.Join(draft.Scope.PayloadClasses, ", "))
	} else if !sec.AllowsProofTechnique(draft.Scope.Techniques) {
		fmt.Fprintf(&sum, "payload classes: none, and none can run: the techniques do not include web, so no proof class applies\n")
	} else {
		fmt.Fprintf(&sum, "payload classes: none named, so the signature opens all %s that are not refused in code; narrow it with --classes\n",
			sec.Plural(len(sec.DefaultProofClasses()), "class", "classes"))
	}
	if len(draft.Scope.Deny) > 0 {
		fmt.Fprintf(&sum, "deny: %s\n", strings.Join(draft.Scope.Deny, ", "))
	}
	if len(draft.Scope.Ambiguous) > 0 {
		fmt.Fprintf(&sum, "ambiguous (will be refused): %s\n", strings.Join(draft.Scope.Ambiguous, ", "))
	}
	for _, r := range draft.Rules {
		if r.Blocking {
			fmt.Fprintf(&sum, "\nBLOCKING RULE: %s\n", r.Text)
		}
	}
	_, printErr := os.Stdout.WriteString(sum.String())
	if strings.TrimSpace(*by) == "" {
		die(2, "\neino sec confirm: say who authorized it with --by \"name\"")
	}
	human := *yes
	if !human {
		if _, err := os.Stdout.WriteString("\nType yes to confirm this exact scope, or anything else to abort: "); err != nil {
			// Nobody is reading stdout, so nothing is being confirmed. Stop
			// before writing rather than confirm a scope nobody saw.
			die(1, "eino sec confirm: stdout is closed, so the scope could not be shown for review; nothing was written")
		}
		line, _ := bufio.NewReader(os.Stdin).ReadString('\n')
		human = strings.EqualFold(strings.TrimSpace(line), "yes")
		if !human {
			die(1, "\nnothing was written.")
		}
	}
	sc, err := sec.ConfirmDraft(d, draft, sec.ConfirmOpts{
		By:             *by,
		Org:            *org,
		Method:         *method,
		SignedAt:       *signedAt,
		DocPath:        *doc,
		Now:            time.Now(),
		HumanConfirmed: true,
	})
	if err != nil {
		die(1, "\neino sec confirm: "+err.Error())
	}
	out := fmt.Sprintf("\nconfirmed. wrote %s\nauthorization: %s, scope hash %s\nstart a session with: eino run --profile security --scope %s \"...\"",
		sec.ScopePathFor(d), sc.Authorization.SignedAt, sc.Authorization.ScopeSHA256[:12], d)
	fmt.Println(out)
	if printErr != nil {
		// The summary could not be shown, but the record is written: say so on
		// stderr so the outcome is not lost with the broken stdout.
		fmt.Fprintln(os.Stderr, out)
	}
}

// attachSecurity loads the engagement and switches a session to the security
// profile. It is the only place the profile is turned on.
func attachSecurity(sess interface {
	AttachSecurity(*sec.Eng)
}, cfg *config.Config, flagScope, flagProfile string, auto bool) (*sec.Eng, error) {
	profile := flagProfile
	if profile == "" {
		profile = cfg.Profile
	}
	if profile != "security" {
		return nil, nil
	}
	if auto {
		return nil, fmt.Errorf("--yes is refused in the security profile: every step needs a human answer, and a flag cannot give one")
	}
	p := flagScope
	if p == "" {
		p = cfg.ScopePath
	}
	if p == "" {
		// No engagement: local targets run without one, and anything public is
		// refused with the same words a missing scope always used. That is the
		// difference between testing your own machine and scanning somebody
		// else's, and it is recorded either way.
		eng, lerr := sec.OpenLocal(filepath.Join(config.Home(), "local"))
		if lerr != nil {
			return nil, lerr
		}
		sess.AttachSecurity(eng)
		return eng, nil
	}
	d, err := absDir(p)
	if err != nil {
		return nil, err
	}
	eng, err := sec.OpenEng(d)
	if err != nil {
		return nil, err
	}
	sess.AttachSecurity(eng)
	return eng, nil
}

// secFindings prints what the engagement has actually stored. It reads the same
// file the tools write, so the command line and the model cannot disagree.
func secFindings(args []string) {
	fs := flag.NewFlagSet("eino sec findings", flag.ExitOnError)
	dir := scopeDirFlag(fs)
	min := fs.String("min-severity", "info", "info, low, medium, high or critical")
	limit := fs.Int("limit", 40, "show at most this many")
	asJSON := fs.Bool("json", false, "print the findings as JSON")
	fs.Parse(args)
	d, err := resolveDir(*dir)
	if err != nil {
		die(1, "eino sec findings: "+err.Error())
	}
	st, err := sec.OpenStore(sec.FindingsPathFor(d))
	if err != nil {
		die(1, "eino sec findings: "+err.Error())
	}
	fs2, err := st.Ranked()
	if err != nil {
		die(1, "eino sec findings: "+err.Error())
	}
	c := sec.Counts(fs2)
	fmt.Printf("findings: %d total, %d with evidence (critical %d, high %d, medium %d, low %d, info %d)\n",
		c["total"], c["with_evidence"], c["critical"], c["high"], c["medium"], c["low"], c["info"])
	var kept []sec.Finding
	for _, f := range fs2 {
		if sec.SeverityAtLeast(f.Severity, *min) {
			kept = append(kept, f)
		}
	}
	if len(kept) == 0 {
		fmt.Printf("nothing at or above %s\n", *min)
		return
	}
	if *asJSON {
		b, err := json.MarshalIndent(kept, "", "  ")
		if err != nil {
			die(1, "eino sec findings: "+err.Error())
		}
		fmt.Println(string(b))
		return
	}
	if len(kept) > *limit {
		kept = kept[:*limit]
	}
	for _, line := range sec.RenderFindings(kept) {
		fmt.Println(line)
	}
	for _, f := range kept {
		fmt.Printf("\n%s [%s/%s] %s\n  why: %s\n  evidence: %s %s (exit %d, audit %d)\n  raw: %s\n",
			f.ID, f.Severity, f.Confidence, f.Title, f.Detail,
			f.Evidence.Tool, strings.Join(f.Evidence.Argv, " "), f.Evidence.Exit, f.Evidence.AuditSeq,
			clipOneLine(f.Evidence.Raw, 160))
	}
}

// clipOneLine keeps a raw evidence line on one terminal line.
func clipOneLine(s string, n int) string {
	s = strings.Join(strings.Fields(s), " ")
	if len(s) <= n {
		return s
	}
	return s[:n] + "..."
}

// secVerify runs the phase 3 verification step over the store. It only ever
// sends GET, one request per finding, and every target goes through the same
// guard as a scan: verification is not a back door around the scope.
func secVerify(args []string) {
	fs := flag.NewFlagSet("eino sec verify", flag.ExitOnError)
	dir := scopeDirFlag(fs)
	all := fs.Bool("all", false, "verify every finding, not only the ones not yet confirmed")
	id := fs.String("id", "", "verify one finding by id")
	asJSON := fs.Bool("json", false, "print the verdicts as JSON")
	timeout := fs.Int("timeout", 10, "seconds per request")
	fs.Parse(args)

	d, err := resolveDir(*dir)
	if err != nil {
		die(1, "eino sec verify: "+err.Error())
	}
	// The record first, and on its own when nothing is asked to be replayed: an
	// engagement whose scope or authorization was edited by hand is not a
	// document to run against, so it is not replayed either. The lines go to
	// stderr under --json so the json stays parseable.
	res := sec.VerifyEngagement(d, time.Now())
	out := os.Stdout
	if *asJSON {
		out = os.Stderr
	}
	for _, line := range res.VerifyLines() {
		fmt.Fprintln(out, line)
	}
	if !res.OK {
		die(1, "eino sec verify: "+res.FirstFailure().Error())
	}
	guard, err := sec.Load(sec.ScopePathFor(d))
	if err != nil {
		die(1, "eino sec verify: "+err.Error())
	}
	if !guard.Scope.Confirmed {
		die(1, "eino sec verify: this scope is a draft. Nothing runs until a person confirms it: eino sec confirm")
	}
	st, err := sec.OpenStore(sec.FindingsPathFor(d))
	if err != nil {
		die(1, "eino sec verify: "+err.Error())
	}
	fs2, err := st.All()
	if err != nil {
		die(1, "eino sec verify: "+err.Error())
	}
	// A bare verify is the record check, and that already passed above. Say so
	// plainly instead of reporting "verified 0 finding(s)", which reads like a
	// replay that found nothing to do rather than one that was not asked for.
	if *id == "" && !*all {
		pending := 0
		for _, f := range fs2 {
			if f.Confidence != sec.ConfidenceConfirmed {
				pending++
			}
		}
		if pending == 0 {
			fmt.Printf("\nnothing to replay: %s, all of them confirmed. The verdict above is the whole answer.\n", sec.Plural(len(fs2), "finding", "findings"))
			return
		}
	}
	if len(fs2) == 0 {
		die(1, "eino sec verify: the store is empty; there is nothing to verify")
	}

	// One GET per finding, and the guard decides whether it may go out.
	getter := sec.HTTPGet{Timeout: time.Duration(*timeout) * time.Second}
	verifier := &sec.Verifier{
		Get: getter,
		InScope: func(url string) error {
			t, err := guard.CheckURL(url)
			if err != nil {
				return err
			}
			if _, err := guard.Check(sec.TechWeb, t.Host); err != nil {
				return err
			}
			return nil
		},
		CVEs: loadCVETable(d),
	}

	var (
		done, refused int
		counts        = map[string]int{}
		verdicts      []sec.Verdict
		notes         []string
	)
	for _, f := range fs2 {
		if *id != "" && f.ID != *id {
			continue
		}
		if *id == "" && !*all && f.Confidence == sec.ConfidenceConfirmed {
			continue
		}
		v, err := verifier.Verify(context.Background(), f)
		if err != nil {
			refused++
			counts["refused"]++
			notes = append(notes, fmt.Sprintf("%s REFUSED  %s", f.ID, err.Error()))
			continue
		}
		done++
		counts[v.Confidence]++
		verdicts = append(verdicts, v)
		// The verdict is written back with the paths that produced it, so the
		// report can say why a finding is confirmed instead of asking to trust it.
		f.Confidence = v.Confidence
		f.EvidenceRuns = append(f.EvidenceRuns, runLines(v)...)
		if _, err := st.Add(f); err != nil {
			die(1, "eino sec verify: could not record the verdict: "+err.Error())
		}
		notes = append(notes, fmt.Sprintf("%s %-10s %s", f.ID, v.Confidence, v.Note))
		for _, p := range v.Paths {
			mark := "no "
			if p.Agrees {
				mark = "yes"
			}
			notes = append(notes, fmt.Sprintf("    %-8s %s  %s", p.Name, mark, p.Detail))
		}
	}

	if *asJSON {
		b, _ := json.MarshalIndent(verdicts, "", "  ")
		fmt.Println(string(b))
	} else {
		for _, n := range notes {
			fmt.Println(n)
		}
	}
	fmt.Printf("verified %s: confirmed %d, likely %d, unverified %d, refused %d\n", sec.Plural(done+refused, "finding", "findings"),
		counts[sec.ConfidenceConfirmed], counts[sec.ConfidenceLikely],
		counts[sec.ConfidenceUnverified], refused)
	if refused > 0 {
		// A refusal is not a pass. Say so in the exit code so a script cannot
		// read "nothing was confirmed" as "everything was fine".
		os.Exit(1)
	}
}

// paramSuffix prints ?param only when a class actually uses one.
func paramSuffix(param string) string {
	if param == "" {
		return ""
	}
	return "?" + param
}

func joinInts(ns []int64) string {
	parts := make([]string, 0, len(ns))
	for _, n := range ns {
		parts = append(parts, fmt.Sprint(n))
	}
	return strings.Join(parts, ", ")
}

func runLines(v sec.Verdict) []string {
	out := []string{"verdict: " + v.Confidence + " - " + v.Note}
	for _, p := range v.Paths {
		state := "disagreed"
		if p.Agrees {
			state = "agreed"
		}
		out = append(out, fmt.Sprintf("%s %s: %s", p.Name, state, p.Detail))
	}
	return out
}

// loadCVETable reads the operator's table. A table that will not parse is
// reported and treated as empty, because guessing ranges is worse than saying
// there are none.
func loadCVETable(dir string) *sec.CVETable {
	t, err := sec.LoadCVETable(sec.CVEPath(dir))
	if err != nil {
		fmt.Fprintln(os.Stderr, "eino sec verify: "+err.Error())
		return &sec.CVETable{}
	}
	return t
}

// secProof runs one proof class against one parameter of one URL, through the
// same guard as everything else, and prints the record. It is the command form
// of the sec_proof tool, so a proof can be re-run by hand exactly as the agent
// ran it.
func secProof(args []string) {
	fs := flag.NewFlagSet("eino sec proof", flag.ExitOnError)
	dir := scopeDirFlag(fs)
	raw := fs.String("url", "", "in-scope URL, with the scheme")
	param := fs.String("param", "", "query parameter to send the payload in")
	class := fs.String("class", "", "one of: "+strings.Join(sec.AllProofClasses(), ", "))
	sessionA := fs.String("session-a", "", "proof.authz and proof.bola: file holding the header of the account doing the asking; bola also reads a line \"X-Eino-Self: <that account's own id>\"")
	sessionB := fs.String("session-b", "", "proof.authz: file holding the header of the account that owns the object")
	payloadVal := fs.String("payload", "", "proof.traversal: the path to send, for example ../../../../tmp/eino-canary.txt")
	canary := fs.String("canary", "", "proof.traversal: the token that was planted in the file")
	fileExt := fs.String("file-ext", "", "proof.upload: the extension to give the uploaded file (txt by default); many apps accept one type and silently drop the rest")
	idField := fs.String("id-field", "", "proof.bola: the field that carries the object id, when the body does not echo the path segment")
	bodyShape := fs.String("body", "form", "proof.storedxss and proof.massassign: the write body shape, form or json")
	value := fs.String("value", "", "the parameter's original value, used as the control; proof.bola: the victim's owner identifier as the body names it")
	nowStr := nowFlag(fs)
	timeout := fs.Int("timeout", 10, "seconds per request")
	asJSON := fs.Bool("json", false, "print the proof record as JSON")
	fs.Parse(args)
	// A class refused in code is answered first: asking for --param before
	// saying what the class is would hand the operator a usage line where the
	// true answer is a refusal.
	if sec.RefusedInCode(*class) {
		text, _ := sec.RefusalFor(*class)
		die(1, "eino sec proof: "+text)
	}
	if *raw == "" || *class == "" || (sec.NeedsParam(*class) && *param == "") {
		die(2, "usage: eino sec proof --url URL --class CLASS [--param P] [--value V] [--dir PATH]")
	}
	d, err := resolveDir(*dir)
	if err != nil {
		die(1, "eino sec proof: "+err.Error())
	}
	// The engagement is opened before the checks so a refusal has somewhere to be
	// written. A refusal that lives only on the terminal is a refusal nobody can
	// audit, and the coverage ledger reads refusals from the log: an unrecorded
	// one would make the class look untried instead of blocked.
	eng, err := sec.OpenEng(d)
	if err != nil {
		die(1, "eino sec proof: "+err.Error())
	}
	defer eng.Close()
	applyNow(eng, *nowStr)
	guard := eng.Guard
	t, err := guard.CheckURL(*raw)
	if err != nil {
		_ = eng.RecordRefusal("sec_proof", *class, sec.Target{Raw: *raw}, sec.TechWeb, err.Error())
		die(1, "eino sec proof: "+err.Error())
	}
	if _, err := eng.Check(sec.TechWeb, t.Host); err != nil {
		die(1, "eino sec proof: "+err.Error())
	}
	if err := guard.AllowsProof(*class); err != nil {
		_ = eng.RecordRefusedRun("sec_proof", *class, t, err.Error())
		die(1, "eino sec proof: "+err.Error())
	}
	// The day's request cap is counted from the log, so a second process on the
	// same day sees the same remaining budget as the first one. The number goes
	// into the prover, which checks it per request: a run can never send past
	// the cap and then report a count over its own limit.
	dayLeft, berr := eng.BudgetLeft()
	if berr != nil {
		_ = eng.RecordRefusedRun("sec_proof", *class, t, berr.Error())
		die(1, "eino sec proof: "+berr.Error())
	}

	argv := []string{"sec_proof", *class, *raw, *param}
	seq, err := eng.RecordProofRun("sec_proof", *class, *raw, *param, t)
	if err != nil {
		die(1, "eino sec proof: "+err.Error())
	}
	p := &sec.Prover{
		Get:       sec.HTTPGet{Timeout: time.Duration(*timeout) * time.Second},
		AuditSeq:  seq,
		Now:       eng.Now,
		DailyLeft: dayLeft,
		// One line in the log per request, with its own sequence number.
		OnRequest: func(method, url string, status, bytes int, millis int64, rerr error) int64 {
			n, _ := eng.RecordRequest("sec_proof", method, url, status, bytes, millis, rerr)
			return n
		},
	}
	// Say what this class can cost before it runs, next to what is left today.
	// A class that walks five injection contexts can spend 13 requests on an
	// endpoint that never differentiates, and an operator should see that
	// coming rather than meet it as a refusal half way through.
	if left, lerr := eng.BudgetLeft(); lerr == nil && !*asJSON {
		worst := sec.BudgetFor(*class)
		switch {
		case left < 0:
			fmt.Fprintf(os.Stderr, "cost: %s can spend up to %d request(s); this engagement has no daily cap\n", *class, worst)
		case left < worst:
			fmt.Fprintf(os.Stderr, "cost: %s can spend up to %d request(s) and %d is left today; the run will stop when the cap is reached\n", *class, worst, left)
		default:
			fmt.Fprintf(os.Stderr, "cost: %s can spend up to %d request(s); %d left today\n", *class, worst, left)
		}
	}
	// The command line is the third door a traversal proof comes through, and it
	// builds its own prover, so it has to plant its own canary: a class that
	// works from the tool and not from the shell is a class half the operators
	// cannot run.
	pt, canaryPath, cleanup, cerr := sec.PrepareTraversal(eng, *class, sec.ProofTarget{URL: *raw, Param: *param, Value: *value,
		SessionA: *sessionA, SessionB: *sessionB, Payload: *payloadVal, Canary: *canary,
		FileExt:  *fileExt,
		IDField:  *idField,
		BodyJSON: strings.EqualFold(*bodyShape, "json")})
	if cerr != nil {
		_ = eng.RecordProofResult(seq, t, *class, sec.OutcomeRefused, cerr.Error(), 0, 1)
		die(1, "eino sec proof: "+cerr.Error())
	}
	defer cleanup()
	rec, perr := p.Prove(context.Background(), *class, pt)
	if canaryPath != "" {
		rec.CanaryPath = canaryPath
	}
	if p.StoppedByDayCap {
		_ = eng.RecordProofResult(seq, t, *class, sec.OutcomeRefused, "the day's request cap stopped the run", rec.BudgetUsed, 1)
		die(1, fmt.Sprintf("eino sec proof: refused (%s): the day's request cap stopped the run after %d of its %d request(s) for %s; raise max_requests_per_day or wait for tomorrow",
			sec.CodeDailyBudget, rec.BudgetUsed, sec.DayCap(eng.Guard), eng.Now().Format("2006-01-02")))
	}
	if perr != nil {
		_ = eng.RecordProofResult(seq, t, *class, sec.OutcomeRefused, perr.Error(), rec.BudgetUsed, 1)
		if errors.Is(perr, sec.ErrDailyBudget) {
			// The cap stopped the run mid-way: it is a refusal, and the message
			// says which cap and how much of it is spent.
			die(1, fmt.Sprintf("eino sec proof: refused (%s): the day's request cap stopped the run after %d of its %d request(s); raise max_requests_per_day or wait for tomorrow",
				sec.CodeDailyBudget, rec.BudgetUsed, sec.DayCap(eng.Guard)))
		}
		die(1, "eino sec proof: "+perr.Error())
	}
	_ = eng.RecordProofResult(seq, t, *class, rec.Outcome, rec.Observed, rec.BudgetUsed, exitForOutcome(rec.Outcome))

	if *asJSON {
		b, _ := json.MarshalIndent(rec, "", "  ")
		fmt.Println(string(b))
		return
	}
	fmt.Print(sec.ProofText(fmt.Sprintf("%s on %s%s (run %d)", *class, t.Host, paramSuffix(*param), seq), rec, *class))
	st, err := sec.OpenStore(sec.FindingsPathFor(d))
	if err != nil {
		die(1, "eino sec proof: "+err.Error())
	}
	// The same class on the same target in the same parameter is one finding,
	// however many days the campaign runs. The second meeting is a sighting -
	// whether or not the effect was there this time.
	cand := sec.Finding{Target: t.Host, TargetURL: *raw, Tags: []string{"class:" + *class, "param:" + *param}}
	if existing, dup := st.FindDuplicate(cand); dup {
		sg := sec.Sighting{At: rec.At, Outcome: rec.Outcome, AuditSeq: seq, Note: rec.Observed}
		if rec.Outcome != sec.OutcomeConfirmed && rec.Outcome != sec.OutcomeLikely {
			// One proof that observes nothing does not decide anything: it is
			// recorded as "not observed" with its date, and the retest is what
			// classifies it. Staying silent here was worse: the report kept the
			// finding live with no sign that the last attempt saw nothing.
			sg.Outcome = sec.OutcomeNotObserved
		}
		updated, aerr := st.AddSighting(existing.ID, sg)
		if aerr != nil {
			die(1, "eino sec proof: could not record the sighting: "+aerr.Error())
		}
		fmt.Printf("  seen again: %s — sighting %d of the same finding, not a second one\n",
			updated.ID, 1+len(updated.Sightings))
		if sg.Outcome == sec.OutcomeNotObserved {
			fmt.Println("  last state: the effect was not observed this time; run `eino sec retest` to classify it")
		}
		return
	}
	if rec.Outcome != sec.OutcomeConfirmed && rec.Outcome != sec.OutcomeLikely {
		if rec.Outcome == sec.OutcomeObserved {
			fmt.Println("  nothing stored: a measurement is not a finding")
			return
		}
		fmt.Println("  nothing stored: no effect was observed")
		return
	}
	f := sec.Finding{
		Title: titleForProof(*class, t.Host, *param, *raw), Severity: "high",
		Confidence: rec.Outcome, Target: t.Host, TargetURL: *raw, Technique: sec.TechWeb, Tool: "sec_proof",
		Detail: rec.Observed, Tags: []string{"class:" + *class, "param:" + *param}, At: rec.At,
		Evidence: sec.Evidence{Tool: "sec_proof", Argv: argv, Target: t.Host, Captured: rec.At,
			AuditSeq: seq, Raw: rec.Request.URL, Note: rec.Replay},
		Proof: &rec,
	}
	stored, err := st.Add(f)
	if err != nil {
		die(1, "eino sec proof: could not store the finding: "+err.Error())
	}
	fmt.Printf("  stored:   %s (%s, %s)\n", stored.ID, stored.Severity, stored.Confidence)
}

// secReport writes the engagement report without opening a session: a report is
// the output of the work, not a step in it.
func secReport(args []string) {
	fs := flag.NewFlagSet("eino sec report", flag.ExitOnError)
	dir := scopeDirFlag(fs)
	asJSON := fs.Bool("json", false, "print the report as JSON instead of writing the files")
	format := fs.String("format", "all", "md, json, html or all: which files to write")
	nowStr := nowFlag(fs)
	fs.Parse(args)
	d, err := resolveDir(*dir)
	if err != nil {
		die(1, "eino sec report: "+err.Error())
	}
	eng, err := sec.OpenEng(d)
	if err != nil {
		die(1, "eino sec report: "+err.Error())
	}
	defer eng.Close()
	applyNow(eng, *nowStr)
	fs2, err := eng.Store.All()
	if err != nil {
		die(1, "eino sec report: "+err.Error())
	}
	recs, err := sec.ReadRecords(sec.AuditPathFor(d))
	if err != nil {
		die(1, "eino sec report: "+err.Error())
	}
	now := time.Now()
	if eng.Now != nil {
		now = eng.Now()
	}
	retests, err := sec.LoadRetests(d)
	if err != nil {
		die(1, "eino sec report: "+err.Error())
	}
	data := sec.BuildReport(eng.Guard, fs2, recs, sec.ReportOptions{
		Version: sec.ReportVersion, BuildDate: sec.ReportBuildDate, Now: now, Retests: retests})
	if *asJSON {
		raw, jerr := sec.ReportJSON(data)
		if jerr != nil {
			die(1, "eino sec report: "+jerr.Error())
		}
		fmt.Println(string(raw))
		return
	}
	// Which files to write. The HTML page is one self-contained file, so it
	// opens on a phone with no network and prints to A4.
	want := strings.ToLower(strings.TrimSpace(*format))
	switch want {
	case "md", "markdown", "json", "html", "all":
	default:
		die(2, "eino sec report: --format is md, json, html or all, not "+*format)
	}
	var md, js, htmlPath string
	if want == "md" || want == "markdown" || want == "all" {
		md, js, err = sec.WriteReport(d, data, now)
		if err != nil {
			die(1, "eino sec report: "+err.Error())
		}
	}
	if want == "json" {
		js, err = sec.WriteReportJSON(d, data, now)
		if err != nil {
			die(1, "eino sec report: "+err.Error())
		}
	}
	if want == "html" || want == "all" {
		htmlPath, err = sec.WriteReportHTML(d, data, now)
		if err != nil {
			die(1, "eino sec report: "+err.Error())
		}
	}
	if want == "md" || want == "markdown" {
		js = ""
	}
	fmt.Printf("%s\n", sec.ReportSummary(data))
	if md != "" {
		fmt.Printf("  markdown: %s\n", md)
	}
	if js != "" {
		fmt.Printf("  json:     %s\n", js)
	}
	if htmlPath != "" {
		fmt.Printf("  html:     %s\n", htmlPath)
	}
	fmt.Printf("  scope:    %s\n", sec.ShortHash(data.Scope.Hash))
	fmt.Printf("  audit:    %s, head %s\n", sec.Plural(len(recs), "record", "records"), sec.ShortHash(data.AuditHead))
}

// exitForOutcome is what a proof's result line records: a confirmed or likely
// proof exits 0, everything else exits 1. The coverage ledger reads the outcome
// field, not this, but a result line whose exit says "fine" for a proof that
// found nothing is the kind of quiet lie the log should not carry.
func exitForOutcome(outcome string) int {
	if outcome == sec.OutcomeConfirmed || outcome == sec.OutcomeLikely || outcome == sec.OutcomeObserved {
		return 0
	}
	return 1
}

// secParams reads one page for the inputs a proof can inject into, and records
// what it found. The record is the point: without it the coverage ledger cannot
// tell "this class found no parameters" from "nobody looked", and those are the
// two sentences it exists to keep apart.

// secCrawl is the crawl as a command line step: it reads the seed page and the
// links it carries, records every page as a discovery, and prints what it read.
// It is the same crawl the agent tool runs, so a person can reproduce the exact
// thing the model did.
func secCrawl(args []string) {
	fs := flag.NewFlagSet("eino sec crawl", flag.ExitOnError)
	dir := scopeDirFlag(fs)
	raw := fs.String("url", "", "in-scope URL to start from")
	maxPages := fs.Int("max-pages", sec.DefaultCrawlPages, "page budget")
	maxDepth := fs.Int("max-depth", sec.DefaultCrawlDepth, "how many links away from the seed to follow")
	timeout := fs.Int("timeout", 10, "seconds per request")
	asJSON := fs.Bool("json", false, "print what was found as JSON")
	fs.Parse(args)
	if *raw == "" {
		die(2, "usage: eino sec crawl --url URL [--max-pages N] [--max-depth N] [--dir PATH]")
	}
	d, err := resolveDir(*dir)
	if err != nil {
		die(1, "eino sec crawl: "+err.Error())
	}
	eng, err := sec.OpenEng(d)
	if err != nil {
		die(1, "eino sec crawl: "+err.Error())
	}
	defer eng.Close()
	t, err := eng.Guard.CheckURL(*raw)
	if err != nil {
		_ = eng.RecordRefusal("sec_crawl", "", sec.Target{Raw: *raw}, sec.TechWeb, err.Error())
		die(1, "eino sec crawl: "+err.Error())
	}
	if _, err := eng.Check(sec.TechWeb, t.Host); err != nil {
		die(1, "eino sec crawl: "+err.Error())
	}
	seq, rerr := eng.RecordRun("sec_crawl", []string{"sec_crawl", *raw}, t, sec.TechWeb)
	if rerr != nil {
		die(1, "eino sec crawl: could not record the run: "+rerr.Error())
	}
	res, cerr := sec.Crawl(context.Background(), sec.HTTPGet{Timeout: time.Duration(*timeout) * time.Second},
		*raw, sec.CrawlOpts{
			MaxPages: *maxPages,
			MaxDepth: *maxDepth,
			Allow: func(u string) error {
				_, aerr := eng.Guard.CheckURL(u)
				return aerr
			},
		})
	if cerr != nil {
		_ = eng.RecordResult(seq, "sec_crawl", t, 1, "crawl failed: "+cerr.Error())
		die(1, "eino sec crawl: "+cerr.Error())
	}
	// One discovery and one request line per page, so the ledger's numbers
	// match the pages the crawl reports.
	if rerr := eng.RecordCrawl(t, res); rerr != nil {
		die(1, "eino sec crawl: could not record the crawl: "+rerr.Error())
	}
	_ = eng.RecordResult(seq, "sec_crawl", t, 0,
		fmt.Sprintf("%d page(s) read, %d parameter(s), %d refused, %d left unfetched",
			res.PagesRead(), len(res.Params), len(res.Refused), res.Skipped))

	if *asJSON {
		b, _ := json.MarshalIndent(res, "", "  ")
		fmt.Println(string(b))
		return
	}
	fmt.Printf("crawl from %s: %d page(s) read, %d request(s), %d parameter name(s) (%d input(s)), %d refused, %d left unfetched (run %d)\n",
		*raw, res.PagesRead(), res.Requests, len(sec.ParamNames(res.Params)), len(res.Params), len(res.Refused), res.Skipped, seq)
	for _, p := range res.Pages {
		if p.Err != "" {
			fmt.Printf("  %s [depth %d] NOT READ: %s\n", p.URL, p.Depth, clipOneLine(p.Err, 160))
			continue
		}
		line := fmt.Sprintf("  %s [depth %d] %d", p.URL, p.Depth, p.Status)
		if len(p.Params) > 0 {
			line += " params: " + strings.Join(sec.ParamNames(p.Params), ", ")
		}
		if p.Links > 0 {
			line += fmt.Sprintf(" · %d link(s)", p.Links)
		}
		fmt.Println(line)
	}
	for _, r := range res.Refused {
		fmt.Printf("  refused, never fetched: %s (%s)\n", r.URL, clipOneLine(r.Reason, 120))
	}
	if res.Skipped > 0 {
		fmt.Printf("%d link(s) were left unfetched when the page budget ran out: that is where the crawl stopped, not where the site ends\n", res.Skipped)
	}
	if len(res.Params) == 0 {
		fmt.Println("no parameter was found on any page that answered. That is a result, not a failure: every page is recorded as nothing-to-test.")
	}
}

// secNote writes an analyst note into the engagement. It is the command line
// twin of the sec_note tool, so a person and the agent write notes the same way
// and into the same chain.
func secNote(args []string) {
	fs := flag.NewFlagSet("eino sec note", flag.ExitOnError)
	dir := scopeDirFlag(fs)
	text := fs.String("text", "", "the note itself")
	target := fs.String("target", "", "optional: the host or URL the note is about")
	service := fs.String("service", "", "optional: the service, for example 5000/tcp http")
	author := fs.String("author", "", "optional: who wrote it")
	fs.Parse(args)
	if strings.TrimSpace(*text) == "" {
		die(2, "usage: eino sec note --text \"...\" [--target H] [--service S] [--dir PATH]")
	}
	d, err := resolveDir(*dir)
	if err != nil {
		die(1, "eino sec note: "+err.Error())
	}
	eng, err := sec.OpenEng(d)
	if err != nil {
		die(1, "eino sec note: "+err.Error())
	}
	defer eng.Close()
	n, err := eng.RecordNote(*target, *service, *text, *author)
	if err != nil {
		die(1, "eino sec note: "+err.Error())
	}
	fmt.Printf("note %d written at %s", n.Seq, n.At)
	if n.Target != "" {
		fmt.Printf(" on %s", n.Target)
	}
	if n.Service != "" {
		fmt.Printf(" (%s)", n.Service)
	}
	fmt.Printf("\nit is in the audit chain and will appear in the report's analyst notes section.\n")
	fmt.Printf("a note is not a finding: it proves nothing and counts for nothing in the coverage ledger.\n")
}

// secResume reads the engagement back and says where the campaign stands. It
// runs nothing: it is the command a person types on day two before deciding what
// to do next.
func secResume(args []string) {
	fs := flag.NewFlagSet("eino sec resume", flag.ExitOnError)
	dir := scopeDirFlag(fs)
	write := fs.Bool("write", false, "also write campaign.json (a snapshot; the log stays the source of truth)")
	asJSON := fs.Bool("json", false, "print the state as JSON")
	fs.Parse(args)
	d, err := resolveDir(*dir)
	if err != nil {
		die(1, "eino sec resume: "+err.Error())
	}
	st, err := sec.Resume(d, time.Now())
	if err != nil {
		die(1, "eino sec resume: "+err.Error())
	}
	if *write {
		if werr := sec.SaveCampaign(d, st); werr != nil {
			die(1, "eino sec resume: could not write campaign.json: "+werr.Error())
		}
	}
	if *asJSON {
		b, _ := json.MarshalIndent(st, "", "  ")
		fmt.Println(string(b))
		return
	}
	fmt.Printf("engagement: %s\n", st.Engagement)
	fmt.Printf("authorized by: %s · %s\n", st.AuthorizedBy, st.Window)
	fmt.Printf("campaign: %s\n", st.Progress())
	fmt.Printf("work so far: %d run(s), %d request(s), %d page(s), %d parameter(s), %d finding(s) (%d confirmed)\n",
		st.Runs, st.Requests, st.Pages, st.Params, st.Findings, st.Confirmed)
	if len(st.PlanSteps) > 0 {
		fmt.Printf("\nplan:\n")
		for _, s := range st.PlanSteps {
			mark := "·"
			switch s.State {
			case sec.StepDone:
				mark = "✓"
			case sec.StepFailed:
				mark = "✗"
			case sec.StepInterrupted:
				mark = "!"
			}
			line := fmt.Sprintf("  %s %d. %s on %s", mark, s.ID, s.Tool, s.Target)
			if s.Class != "" {
				line += " (" + s.Class + ")"
			}
			line += "  " + s.State
			if s.Detail != "" {
				line += ": " + s.Detail
			}
			fmt.Println(line)
		}
	}
	if st.NextStep != nil {
		fmt.Printf("\nnext step: %d. %s on %s", st.NextStep.ID, st.NextStep.Tool, st.NextStep.Target)
		if st.NextStep.Class != "" {
			fmt.Printf(" (%s)", st.NextStep.Class)
		}
		fmt.Printf("\n  %s\n", st.NextCommand())
	} else if len(st.PlanSteps) > 0 {
		fmt.Printf("\nthe plan is finished. Nothing is left to run; the report is the next thing to write.\n")
	}
	if len(st.Interrupted) > 0 {
		fmt.Printf("\ninterrupted (a run with no result: the machine stopped, or the tool died):\n")
		for _, line := range st.Interrupted {
			fmt.Printf("  %s\n", line)
		}
		fmt.Printf("  these are not results. Re-run the step rather than assuming it did or did not happen.\n")
	}
	if len(st.Notes) > 0 {
		fmt.Printf("\nanalyst notes (%d):\n", len(st.Notes))
		for _, n := range st.Notes {
			where := n.Target
			if n.Service != "" {
				where += " (" + n.Service + ")"
			}
			if where == "" {
				where = "the engagement"
			}
			fmt.Printf("  %s · %s · %s\n", n.At, where, n.Text)
		}
	}
	if *write {
		fmt.Printf("\nwrote %s (a snapshot: the log is the source of truth)\n", sec.CampaignPathFor(d))
	}
}

func secParams(args []string) {
	fs := flag.NewFlagSet("eino sec params", flag.ExitOnError)
	dir := scopeDirFlag(fs)
	raw := fs.String("url", "", "in-scope URL to read for injectable parameters")
	timeout := fs.Int("timeout", 10, "seconds for the request")
	asJSON := fs.Bool("json", false, "print what was found as JSON")
	fs.Parse(args)
	if *raw == "" {
		die(2, "usage: eino sec params --url URL [--dir PATH]")
	}
	d, err := resolveDir(*dir)
	if err != nil {
		die(1, "eino sec params: "+err.Error())
	}
	eng, err := sec.OpenEng(d)
	if err != nil {
		die(1, "eino sec params: "+err.Error())
	}
	defer eng.Close()
	t, err := eng.Guard.CheckURL(*raw)
	if err != nil {
		_ = eng.RecordRefusal("sec_params", "", sec.Target{Raw: *raw}, sec.TechWeb, err.Error())
		die(1, "eino sec params: "+err.Error())
	}
	if _, err := eng.Check(sec.TechWeb, t.Host); err != nil {
		die(1, "eino sec params: "+err.Error())
	}
	disc, derr := sec.Discover(context.Background(), sec.HTTPGet{Timeout: time.Duration(*timeout) * time.Second}, *raw)
	if derr != nil {
		// A page that did not answer is not a page with no inputs. Saying "0
		// parameters" here would be the silent zero this tool must never print.
		die(1, "eino sec params: "+derr.Error())
	}
	names := sec.ParamNames(disc.Params)
	// A discovery is a step too: without a run and a result the campaign could
	// never mark a sec_params plan step as done.
	runSeq, runErr := eng.RecordRun("sec_params", []string{"sec_params", *raw}, t, sec.TechWeb)
	if runErr != nil {
		die(1, "eino sec params: could not record the run: "+runErr.Error())
	}
	// The page was fetched, so the ledger counts it: a run with no request
	// lines reads as "0 requests" next to work that really went out.
	_, _ = eng.RecordRequest("sec_params", "GET", disc.URL, disc.Status, disc.Bytes, 0, nil)
	_ = eng.RecordResult(runSeq, "sec_params", t, 0, fmt.Sprintf("%s, status %d", sec.Plural(len(names), "parameter", "parameters"), disc.Status))
	seq, rerr := eng.RecordDiscover(t, *raw, names)
	if rerr != nil {
		die(1, "eino sec params: could not record the discovery: "+rerr.Error())
	}

	if *asJSON {
		b, _ := json.MarshalIndent(struct {
			URL    string      `json:"url"`
			Status int         `json:"status"`
			Bytes  int         `json:"bytes"`
			Run    int64       `json:"run"`
			Params []sec.Param `json:"params"`
		}{disc.URL, disc.Status, disc.Bytes, seq, disc.Params}, "", "  ")
		fmt.Println(string(b))
		return
	}

	var q, f, l int
	for _, p := range disc.Params {
		switch p.Where {
		case sec.ParamQuery:
			q++
		case sec.ParamForm:
			f++
		case sec.ParamLink:
			l++
		}
	}
	fmt.Printf("%s: %d parameter(s), status %d, %d bytes (run %d)\n", disc.URL, len(disc.Params), disc.Status, disc.Bytes, seq)
	if len(disc.Params) == 0 {
		fmt.Printf("  no injectable input: %d query, %d form field, %d link parameter.\n", q, f, l)
		fmt.Println("  that is a result, not a failure: this page has nothing to inject into, and the coverage ledger records it as nothing-to-test.")
		return
	}
	for _, p := range disc.Params {
		fmt.Printf("  %-24s %s\n", p.Name, p.Where)
	}
	fmt.Printf("  %d query, %d form field, %d link parameter.\n", q, f, l)
	fmt.Printf("next: eino sec proof --url '%s' --param NAME --class proof.echo --dir %s\n", disc.URL, d)
}

// secCoverage prints the ledger: what was exercised, with what numbers, and
// every pair that was left with the reason it was left.
func secCoverage(args []string) {
	fs := flag.NewFlagSet("eino sec coverage", flag.ExitOnError)
	dir := scopeDirFlag(fs)
	nowStr := nowFlag(fs)
	asJSON := fs.Bool("json", false, "print the ledger as JSON")
	fs.Parse(args)
	d, err := resolveDir(*dir)
	if err != nil {
		die(1, "eino sec coverage: "+err.Error())
	}
	eng, err := sec.OpenEng(d)
	if err != nil {
		die(1, "eino sec coverage: "+err.Error())
	}
	defer eng.Close()
	applyNow(eng, *nowStr)
	records, rerr := sec.ReadRecords(sec.AuditPathFor(d))
	if rerr != nil {
		die(1, "eino sec coverage: "+rerr.Error())
	}
	findings, ferr := eng.Store.All()
	if ferr != nil {
		die(1, "eino sec coverage: "+ferr.Error())
	}
	cov := sec.BuildCoverage(eng.Guard, records, findings)
	if *asJSON {
		b, _ := json.MarshalIndent(cov, "", "  ")
		fmt.Println(string(b))
		return
	}
	for _, line := range sec.RenderCoverage(cov) {
		fmt.Println(line)
	}
}

// secRetest replays each finding's own recorded request and says what the
// target does now. The verdict is the class's own judgement, run again on the
// same request: not a new request that happens to look similar.
// titleForProof names the thing that was proved without empty brackets: a
// class that takes no parameter (bola, headers, upload) has nothing to put
// there, and "proved on 127.0.0.1 ()" is a title nobody can read.
func titleForProof(class, host, param, raw string) string {
	if strings.TrimSpace(param) != "" {
		return fmt.Sprintf("%s proved on %s (%s)", class, host, param)
	}
	if u, err := url.Parse(raw); err == nil && u.Path != "" && u.Path != "/" {
		return fmt.Sprintf("%s proved on %s%s", class, host, u.Path)
	}
	return fmt.Sprintf("%s proved on %s", class, host)
}

// secSession writes the session file the proof classes read. The file format is
// a convention (a header line, and an X-Eino-Self line for the account), and a
// convention a person has to remember is a step they can get wrong; a command
// that writes it is one command.
func secSession(args []string) {
	if len(args) == 0 || args[0] != "add" {
		die(2, "usage: eino sec session add --name NAME --header 'H: value' [--self ID] [--self-url URL --self-field FIELD] --out PATH")
	}
	fs := flag.NewFlagSet("eino sec session add", flag.ExitOnError)
	dir := scopeDirFlag(fs)
	name := fs.String("name", "", "what this session is, for example bob")
	header := fs.String("header", "", "the header line the target wants, for example 'Authorization: Bearer ...' or 'Cookie: token=...'")
	self := fs.String("self", "", "the account's own identifier, as the target's responses name it")
	selfURL := fs.String("self-url", "", "a URL that answers with the account, called once now so the identifier does not have to be known")
	selfField := fs.String("self-field", "", "the field in that answer that carries the account, for example username")
	out := fs.String("out", "", "where to write the session file")
	fs.Parse(flagsFirst(fs, args))
	if strings.TrimSpace(*header) == "" {
		die(2, "eino sec session add: --header is required, for example --header 'Authorization: Bearer ...'")
	}
	if strings.TrimSpace(*out) == "" {
		die(2, "eino sec session add: --out is required, so you can see where the file went")
	}
	hdrName, hdrValue := splitHeader(*header)
	if hdrName == "" || hdrValue == "" {
		die(2, "eino sec session add: --header must be a header line, for example 'Authorization: Bearer ...'")
	}

	who := strings.TrimSpace(*self)
	learned := ""
	if strings.TrimSpace(*selfURL) != "" {
		if strings.TrimSpace(*selfField) == "" {
			die(2, "eino sec session add: --self-url needs --self-field, so the answer can be read")
		}
		// One request, now, while a person is watching. Nothing is cached and
		// no proof spends a request on it later.
		get := sec.HTTPGet{Timeout: 10 * time.Second}
		// Only an engagement the person named is consulted: this command is
		// about a session, not about a target, and it should not announce which
		// engagement happens to be the most recent one.
		if strings.TrimSpace(*dir) != "" {
			if eng, eerr := sec.OpenEng(*dir); eerr == nil && eng.Guard != nil {
				if _, cerr := eng.Guard.CheckURL(*selfURL); cerr != nil {
					die(1, "eino sec session add: "+cerr.Error())
				}
			}
		}
		// The self URL is called as that session: the answer is about this
		// account, and an anonymous call would learn nothing.
		res, gerr := get.GetWith(context.Background(), *selfURL, sec.GetOptions{Headers: map[string]string{hdrName: hdrValue}})
		if gerr != nil {
			fmt.Fprintf(os.Stderr, "eino sec session add: the self URL did not answer: %v\n", gerr)
		} else if res.Status != 200 {
			fmt.Fprintf(os.Stderr, "eino sec session add: the self URL answered %d, so the account was not learned\n", res.Status)
		} else if got, ok := jsonStringField(res.Body, *selfField); !ok || got == "" {
			fmt.Fprintf(os.Stderr, "eino sec session add: the answer carries no %q field, so the account was not learned\n", *selfField)
		} else {
			who = got
			learned = fmt.Sprintf("learned %s from %s.%s\n", got, *selfURL, *selfField)
		}
	}

	var b strings.Builder
	fmt.Fprintf(&b, "%s: %s\n", hdrName, hdrValue)
	if who != "" {
		fmt.Fprintf(&b, "X-Eino-Self: %s\n", who)
	}
	if err := os.MkdirAll(filepath.Dir(*out), 0o700); err != nil && filepath.Dir(*out) != "." {
		die(1, "eino sec session add: "+err.Error())
	}
	if err := os.WriteFile(*out, []byte(b.String()), 0o600); err != nil {
		die(1, "eino sec session add: "+err.Error())
	}
	if learned != "" {
		fmt.Print(learned)
	}
	// The header value is a secret: it is written, not echoed. The fingerprint
	// is enough to tell two sessions apart on screen.
	fmt.Printf("wrote %s (%s session %q, header %s kept, fingerprint %s)\n", *out, *name, hdrName, hdrName, sec.SessionFingerprint(hdrValue))
	if who == "" {
		fmt.Printf("no self line: pass --self or --self-url, or a class that needs to know who is asking will report inconclusive\n")
	} else {
		fmt.Printf("self: %s\n", who)
	}
}

// splitHeader splits "Name: value" without caring about the case of the name.
func splitHeader(line string) (string, string) {
	i := strings.Index(line, ":")
	if i <= 0 {
		return "", ""
	}
	return strings.TrimSpace(line[:i]), strings.TrimSpace(line[i+1:])
}

// jsonStringField reads one field out of a JSON answer, at any depth.
func jsonStringField(body, field string) (string, bool) {
	var v any
	if err := json.Unmarshal([]byte(body), &v); err != nil {
		return "", false
	}
	var walk func(any) (string, bool)
	walk = func(node any) (string, bool) {
		switch n := node.(type) {
		case map[string]any:
			for k, val := range n {
				if strings.EqualFold(k, field) {
					switch vv := val.(type) {
					case string:
						return strings.TrimSpace(vv), true
					case float64:
						return fmt.Sprintf("%d", int64(vv)), true
					}
				}
			}
			for _, val := range n {
				if got, ok := walk(val); ok {
					return got, true
				}
			}
		case []any:
			for _, val := range n {
				if got, ok := walk(val); ok {
					return got, true
				}
			}
		}
		return "", false
	}
	return walk(v)
}

func secRetest(args []string) {
	fs := flag.NewFlagSet("eino sec retest", flag.ExitOnError)
	dir := scopeDirFlag(fs)
	timeout := fs.Int("timeout", 10, "seconds per request")
	asJSON := fs.Bool("json", false, "print the results as JSON")
	idFlag := fs.String("id", "", "retest one finding by its id")
	retSessionA := fs.String("session-a", "", "the session the recorded proof used, for classes that need one (bola, authz)")
	retSessionB := fs.String("session-b", "", "the owning session, for proof.authz")
	retValue := fs.String("value", "", "the victim identifier the proof was given, for proof.bola")
	retIDField := fs.String("id-field", "", "the field that carries the object id, for proof.bola")
	nowStr := nowFlag(fs)
	// The id may be written before or after the flags. flagsFirst moves the
	// flags in front of the positional and keeps each flag's value with it, so
	// `sec retest F-123 --session-a file` works and no flag silently loses its
	// argument.
	fs.Parse(flagsFirst(fs, args))
	var idArg string
	if fs.NArg() > 0 {
		idArg = fs.Arg(0)
	}
	only := idArg
	if only == "" {
		only = *idFlag
	}
	d, err := resolveDir(*dir)
	if err != nil {
		die(1, "eino sec retest: "+err.Error())
	}
	eng, err := sec.OpenEng(d)
	if err != nil {
		die(1, "eino sec retest: "+err.Error())
	}
	defer eng.Close()
	all, err := eng.Store.All()
	if err != nil {
		die(1, "eino sec retest: "+err.Error())
	}
	applyNow(eng, *nowStr)
	var todo []sec.Finding
	for _, f := range all {
		if only != "" && !strings.EqualFold(f.ID, only) {
			continue
		}
		if f.Proof == nil {
			continue
		}
		todo = append(todo, f)
	}
	if len(todo) == 0 {
		if only != "" {
			die(1, "eino sec retest: no finding with a proof record matches "+only)
		}
		fmt.Println("nothing to retest: the store holds no finding with a proof record")
		return
	}
	retestLeft, berr := eng.BudgetLeft()
	if berr != nil {
		die(1, "eino sec retest: "+berr.Error())
	}
	var results []sec.RetestResult
	for _, f := range todo {
		res, rerr := retestOne(eng, d, f, *timeout, retestLeft, sec.RetestOpts{
			SessionA: *retSessionA, SessionB: *retSessionB, Value: *retValue, IDField: *retIDField})
		if rerr != nil {
			// A refusal is a refusal: it is written to the log and printed, and
			// the run stops rather than sending anything for the rest.
			die(1, "eino sec retest: "+rerr.Error())
		}
		results = append(results, res)
	}
	if *asJSON {
		b, _ := json.MarshalIndent(results, "", "  ")
		fmt.Println(string(b))
		return
	}
	for _, r := range results {
		printRetest(r)
	}
	if len(results) > 1 {
		fmt.Println()
		fmt.Println(sec.RetestSummaryLine(results))
	}
}

// retestOne sends the guard, the prover and the log through one finding.
func retestOne(eng *sec.Eng, dir string, f sec.Finding, timeout, dayLeft int, opts sec.RetestOpts) (sec.RetestResult, error) {
	pr := f.Proof
	target, terr := eng.Guard.CheckURL(pr.Request.URL)
	if terr != nil {
		_ = eng.RecordRefusal("sec_retest", pr.Class, sec.Target{Raw: pr.Request.URL}, sec.TechWeb, terr.Error())
		return sec.RetestResult{}, terr
	}
	if _, cerr := eng.Check(sec.TechWeb, target.Host); cerr != nil {
		return sec.RetestResult{}, cerr
	}
	if aerr := eng.Guard.AllowsProof(pr.Class); aerr != nil {
		_ = eng.RecordRefusedRun("sec_retest", pr.Class, target, aerr.Error())
		return sec.RetestResult{}, aerr
	}
	seq, rerr := eng.RecordProofRun("sec_retest", pr.Class, pr.Request.URL, f.Param(), target)
	if rerr != nil {
		return sec.RetestResult{}, rerr
	}
	p := &sec.Prover{
		Get:       sec.HTTPGet{Timeout: time.Duration(timeout) * time.Second},
		AuditSeq:  seq,
		Now:       eng.Now,
		DailyLeft: dayLeft,
		OnRequest: func(method, url string, status, bytes int, millis int64, e error) int64 {
			n, _ := eng.RecordRequest("sec_retest", method, url, status, bytes, millis, e)
			return n
		},
	}
	res, err := sec.RetestFindingWith(context.Background(), p, eng.Guard, f, opts)
	if err != nil {
		_ = eng.RecordProofResult(seq, target, pr.Class, sec.OutcomeRefused, err.Error(), res.Requests, 1)
		return res, err
	}
	res.AuditSeq = seq
	_ = eng.RecordProofResult(seq, target, pr.Class, res.Verdict, res.Reason, res.Requests, 0)
	if err := sec.AppendRetest(dir, res); err != nil {
		return res, err
	}
	return res, nil
}

// printRetest is the terminal view. Changed and not-reproducible are the two a
// client asks about, so they are the two that cannot be mistaken for each other:
// one is marked as needing a person, the other says the test did not run.
func printRetest(r sec.RetestResult) {
	fmt.Printf("%s  %-14s %s\n", r.FindingID, r.Class, sec.VerdictTag(r.Verdict))
	fmt.Printf("  target:   %s%s\n", r.Target, paramSuffix(r.Param))
	fmt.Printf("  recorded: %s\n", r.OriginalAt)
	fmt.Printf("  retested: %s\n", r.RetestedAt)
	fmt.Printf("  reason:   %s\n", r.Reason)
	if r.Response.Status != 0 {
		fmt.Printf("  response: %d, %d bytes, hash %s\n", r.Response.Status, r.Response.Length, sec.ShortHash(r.Response.Hash))
	}
	if len(r.AuditSeqs) > 0 {
		fmt.Printf("  audit:    seq %s\n", joinInts(r.AuditSeqs))
	}
	if r.Replay != "" {
		fmt.Printf("  replay:   %s\n", r.Replay)
	}
	if r.Verdict == sec.RetestChanged {
		fmt.Println("  >> a person has to look at this one: the target answers differently and the class cannot call it fixed or confirmed")
	}
	if r.Verdict == sec.RetestNotReproducible {
		fmt.Println("  >> the test did not run; this is not a fix")
	}
}

// secAnchor is the half of the chain that lives outside the engagement: a copy
// of the head kept where an edit to the log cannot reach it, and a receipt the
// operator keeps somewhere the machine cannot reach at all.
func secAnchor(args []string) {
	if len(args) == 0 {
		die(2, "eino sec anchor: give a subcommand: write, show or verify")
	}
	switch args[0] {
	case "write":
		fs := flag.NewFlagSet("sec anchor write", flag.ExitOnError)
		dir := scopeDirFlag(fs)
		fs.Parse(args[1:])
		d, err := resolveDir(*dir)
		if err != nil {
			die(1, "eino sec anchor write: "+err.Error())
		}
		a, err := sec.WriteAnchor(d)
		if err != nil {
			die(1, "eino sec anchor write: "+err.Error())
		}
		fmt.Printf("anchored %s at record %d\n  %s\n  kept at %s\n", a.Engagement, a.Seq, a.Head, sec.AnchorPathFor(d))
		fmt.Printf("receipt (keep this off the machine):\n  %s\n", sec.Receipt(a))
	case "show":
		fs := flag.NewFlagSet("sec anchor show", flag.ExitOnError)
		dir := scopeDirFlag(fs)
		fs.Parse(args[1:])
		d, err := resolveDir(*dir)
		if err != nil {
			die(1, "eino sec anchor show: "+err.Error())
		}
		a, err := sec.ReadAnchor(d)
		if err != nil {
			die(1, "eino sec anchor show: "+err.Error())
		}
		fmt.Printf("%s\nrecord %d\nhead %s\nwritten %s\n", a.Engagement, a.Seq, a.Head, a.At)
		fmt.Printf("receipt (keep this off the machine):\n  %s\n", sec.Receipt(a))
	case "verify":
		fs := flag.NewFlagSet("sec anchor verify", flag.ExitOnError)
		dir := scopeDirFlag(fs)
		expect := fs.String("expect", "", "a receipt to check against")
		fs.Parse(args[1:])
		d, err := resolveDir(*dir)
		if err != nil {
			die(1, "eino sec anchor verify: "+err.Error())
		}
		if *expect != "" {
			fields := strings.Fields(*expect)
			if len(fields) == 1 {
				b, rerr := os.ReadFile(sec.AuditPathFor(d))
				if rerr != nil {
					die(1, "eino sec anchor verify: "+rerr.Error())
				}
				seq, head, verr := sec.VerifyChainBytes(b)
				if verr != nil {
					die(1, "eino sec anchor verify: "+verr.Error())
				}
				if err := sec.CheckReceipt(d, seq, fields[0]); err != nil {
					die(1, "eino sec anchor verify: "+err.Error())
				}
				fmt.Printf("the head on the receipt is the head of record %d: %s\n", seq, head)
				return
			}
			var seq int64
			if _, serr := fmt.Sscanf(fields[0], "%d", &seq); serr != nil {
				die(2, "eino sec anchor verify: --expect takes a record number and a head")
			}
			if err := sec.CheckReceipt(d, seq, fields[1]); err != nil {
				die(1, "eino sec anchor verify: "+err.Error())
			}
			fmt.Printf("record %d matches the receipt\n", seq)
			return
		}
		a, seq, head, verr := sec.VerifyAgainstAnchor(d)
		if verr != nil {
			die(1, "eino sec anchor verify: "+verr.Error())
		}
		fmt.Printf("anchor at record %d, log at record %d: intact\n  head %s\n", a.Seq, seq, head)
		if seq > a.Seq {
			fmt.Printf("  %d record(s) newer than the anchor; run `eino sec anchor write` to move it forward\n", seq-a.Seq)
		}
	default:
		die(2, "eino sec anchor: unknown subcommand "+args[0]+"; give write, show or verify")
	}
}

// secCanary is the one write this tool makes on a target, and it is two
// commands on purpose: plant prints what the proof needs, cleanup removes it and
// records the outcome. Neither can be reached without the scope granting it.
func secCanary(args []string) {
	if len(args) == 0 {
		die(2, "eino sec canary: give a subcommand: plant or cleanup")
	}
	switch args[0] {
	case "plant":
		fs := flag.NewFlagSet("sec canary plant", flag.ExitOnError)
		dir := scopeDirFlag(fs)
		depth := fs.Int("depth", 7, "how many directories the payload climbs out of the served directory")
		reason := fs.String("reason", "traversal proof fixture", "why this file is being planted; it goes in the audit line")
		fs.Parse(args[1:])
		d, err := resolveDir(*dir)
		if err != nil {
			die(1, "eino sec canary plant: "+err.Error())
		}
		eng, err := sec.OpenEng(d)
		if err != nil {
			die(1, "eino sec canary plant: "+err.Error())
		}
		defer eng.Close()
		c, err := sec.PlantCanary(eng.Guard, eng, *depth, *reason)
		if err != nil {
			die(1, "eino sec canary plant: "+err.Error())
		}
		token, err := sec.CanaryToken(c.Path)
		if err != nil {
			die(1, "eino sec canary plant: the file was written but cannot be read back: "+err.Error())
		}
		fmt.Printf("planted %s (%d bytes)\n  payload for the proof: %s\n  token: %s\n  token sha256 (in the log): %s\n",
			c.Path, c.Size, c.Payload, token, c.TokenHash)
		fmt.Printf("remove it afterwards with: eino sec canary cleanup --path %s --reason \"proof finished\"\n", c.Path)
	case "cleanup":
		fs := flag.NewFlagSet("sec canary cleanup", flag.ExitOnError)
		dir := scopeDirFlag(fs)
		path := fs.String("path", "", "the canary file to remove")
		reason := fs.String("reason", "proof finished", "why it is being removed; it goes in the audit line")
		fs.Parse(args[1:])
		if *path == "" {
			die(2, "eino sec canary cleanup: --path is required")
		}
		d, err := resolveDir(*dir)
		if err != nil {
			die(1, "eino sec canary cleanup: "+err.Error())
		}
		eng, err := sec.OpenEng(d)
		if err != nil {
			die(1, "eino sec canary cleanup: "+err.Error())
		}
		defer eng.Close()
		c := sec.Canary{Path: *path}
		if err := sec.CleanupCanary(eng, c, *reason); err != nil {
			die(1, "eino sec canary cleanup: "+err.Error())
		}
		fmt.Printf("removed %s\n", *path)
	default:
		die(2, "eino sec canary: unknown subcommand "+args[0]+"; give plant or cleanup")
	}
}

// secBackup writes one bundle of an engagement. It copies, it does not run
// anything: a backup that touched the target would be a scan.
func secBackup(args []string) {
	fs := flag.NewFlagSet("eino sec backup", flag.ExitOnError)
	dir := scopeDirFlag(fs)
	out := fs.String("out", "", "the bundle to write (default: NAME-backup-<time>.tar.gz in the current directory)")
	fs.Parse(args)
	d, err := resolveDir(*dir)
	if err != nil {
		die(1, "eino sec backup: "+err.Error())
	}
	path := *out
	if strings.TrimSpace(path) == "" {
		path = fmt.Sprintf("%s-backup-%s.tar.gz", filepath.Base(d), time.Now().Format("20060102-150405"))
	}
	m, err := sec.Backup(d, path)
	if err != nil {
		die(1, "eino sec backup: "+err.Error())
	}
	fmt.Printf("wrote %s\n", path)
	fmt.Printf("  engagement %s, %d record(s), chain head %s\n", m.Engagement, m.Records, sec.ShortHash(m.Head))
	fmt.Printf("  %d file(s), %d finding(s), key %s\n", len(m.Files), m.Findings, m.KeyID)
	if m.Anchor != nil {
		fmt.Printf("  anchor at backup time: %d record(s) at %s\n", m.Anchor.Seq, sec.ShortHash(m.Anchor.Head))
	} else {
		fmt.Printf("  no anchor for this engagement yet: the bundle's chain is consistent but nothing outside it says how long it was\n")
	}
	fmt.Printf("the bundle carries the engagement key: store it as sensitive as the directory it came from.\n")
	fmt.Printf("a restore checks it: `eino sec restore --from %s`\n", path)
}

// secRestore lands a bundle and then checks what landed.
func secRestore(args []string) {
	fs := flag.NewFlagSet("eino sec restore", flag.ExitOnError)
	from := fs.String("from", "", "the bundle to restore")
	into := fs.String("into", "", "where to restore it (default: the current directory)")
	force := fs.Bool("force", false, "replace what is already there")
	fs.Parse(args)
	if strings.TrimSpace(*from) == "" {
		die(2, "usage: eino sec restore --from FILE [--into PATH] [--force]")
	}
	dest := *into
	if strings.TrimSpace(dest) == "" {
		dest = "."
	}
	m, err := sec.Restore(*from, dest, *force)
	if err != nil {
		die(1, "eino sec restore: "+err.Error())
	}
	fmt.Print(sec.RestoreNote(dest, m))
}
