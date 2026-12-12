// EINO is two things in one binary: a terminal security agent for pentests the
// operator is authorised to run (eino sec), and a coding agent that keeps
// working when a free model runs out. The first line of the help says both,
// because someone who installs this to do a pentest should not have to read a
// coding agent's description to find out he has the right tool.
package main

import (
	"context"
	"flag"
	"fmt"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"sort"
	"strings"
	"syscall"
	"time"

	tea "github.com/charmbracelet/bubbletea"
	"github.com/wesoff98-creator/eino/internal/agent"
	"github.com/wesoff98-creator/eino/internal/checkpoint"
	"github.com/wesoff98-creator/eino/internal/config"
	"github.com/wesoff98-creator/eino/internal/gateway"
	"github.com/wesoff98-creator/eino/internal/mockgw"
	"github.com/wesoff98-creator/eino/internal/sec"
	"github.com/wesoff98-creator/eino/internal/tools"
	"github.com/wesoff98-creator/eino/internal/tui"
)

const version = "0.1.6"

// buildDate is set at build time with -X main.buildDate=<date>. A report names
// the build that produced it, so a reader can tell two runs apart.
var buildDate = ""

// einoToolPath puts the tools EINO installed in front of PATH, so a stale or
// wrong binary earlier in the path cannot shadow the one the tool checked.
func einoToolPath() {
	home, err := os.UserHomeDir()
	if err != nil {
		return
	}
	dir := filepath.Join(home, ".eino", "bin")
	if st, err := os.Stat(dir); err == nil && st.IsDir() {
		os.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
	}
}

func main() {
	einoToolPath()
	// A closed stdout must not kill the process in the middle of a write. A
	// person piping `eino sec confirm | head -3` would otherwise lose the
	// authorization record to SIGPIPE after the summary printed.
	signal.Ignore(syscall.SIGPIPE)
	// The report names its own build. Set once, here, so every path that writes
	// one gets the same answer.
	sec.ReportVersion = version
	sec.ReportBuildDate = buildDate
	args := os.Args[1:]
	cmd := ""
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		cmd = args[0]
		args = args[1:]
	} else if len(args) > 0 {
		// The version and help flags are commands like any other: a first run
		// that says "flag provided but not defined: -version" is a bad hello.
		switch args[0] {
		case "--version", "-v":
			cmd = "version"
			args = args[1:]
		case "--help", "-h":
			cmd = "help"
			args = args[1:]
		}
	}
	switch cmd {
	case "":
		// No arguments opens the security chat. One product, offensive security,
		// and the thing a person wants when they type the binary's name: a prompt
		// they can type a sentence into. Not a console that needs keys, not a
		// menu, not a splash. The only thing in front of it is the signed scope,
		// because nothing runs without one.
		dir, ok := latestSignedEngagement()
		if !ok {
			fmt.Print(firstRun)
			return
		}
		runTUI(append([]string{"--profile", "security", "--scope", dir}, args...), false)
	case "chat":
		// Kept, not advertised: the coding TUI is still reachable by name for
		// anyone who used it before, and it is not in the help, the README or the
		// release notes.
		runTUI(args, false)
	case "connect":
		runTUI(args, true)
	case "run":
		runHeadless(args)
	case "undo":
		undoCmd(args)
	case "sessions":
		sessionsCmd(args)
	case "sec":
		secCmd(args)
	case "doctor":
		doctor(args)
	case "models":
		listModels(args)
	case "provider":
		providerCmd(args)
	case "demo":
		demoCmd(args)
	case "mockgw":
		mockgwCmd(args)
	case "version", "--version", "-v":
		fmt.Println("eino " + version)
	case "help", "--help", "-h":
		usage()
	default:
		fmt.Fprintf(os.Stderr, "eino: unknown command %q\n\n", cmd)
		usage()
		os.Exit(2)
	}
}

// firstRun is what a person sees the first time they type eino with nothing
// else. It is the whole product in four lines: what it is, and the three
// commands that get from nothing to a signed scope.
const firstRun = `eino — authorized offensive security testing

No engagement yet. Start with the scope, because nothing runs without one:

  eino sec init --engagement "client-name"    write an unconfirmed scope
  eino sec confirm --dir PATH --by "you"      review it and sign it
  eino                                       the console, once one exists

eino sec --help lists everything: crawl, params, proof, findings, coverage,
verify, resume, bench, report.
`

// latestSignedEngagement returns the most recently signed engagement, which is
// the one a bare eino opens the chat on. A draft does not count: the signature is
// what makes the tool allowed to do anything at all.
func latestSignedEngagement() (string, bool) {
	root := filepath.Join(config.Home(), "sec")
	entries, err := os.ReadDir(root)
	if err != nil {
		return "", false
	}
	best, bestMod := "", time.Time{}
	for _, e := range entries {
		if !e.IsDir() {
			continue
		}
		p := filepath.Join(root, e.Name())
		info, ierr := os.Stat(sec.ScopePathFor(p))
		if ierr != nil {
			continue
		}
		if info.ModTime().After(bestMod) {
			best, bestMod = p, info.ModTime()
		}
	}
	return best, best != ""
}

// anyEngagement reports whether there is an engagement to open a console over.
func anyEngagement() bool {
	root := filepath.Join(config.Home(), "sec")
	entries, err := os.ReadDir(root)
	if err != nil {
		return false
	}
	for _, e := range entries {
		if !e.IsDir() {
			continue
		}
		p := filepath.Join(root, e.Name())
		if _, err := os.Stat(sec.ScopePathFor(p)); err == nil {
			return true
		}
		if _, err := os.Stat(filepath.Join(p, "scope.draft.json")); err == nil {
			return true
		}
	}
	return false
}

func usage() {
	fmt.Print(`eino — authorized offensive security testing

usage:
  eino                     the security console, over the engagements in ~/.eino/sec
  eino sec init ...        create an unconfirmed scope for an engagement
  eino sec import ...      read a program page into a draft scope
  eino sec confirm ...     review a draft and authorize it
  eino sec show            the engagement, its plan and its audit head
  eino sec check TARGET    ask the guard about one target
  eino sec crawl --url U   follow a page's links and record what each one offers
  eino sec params --url U  read a page for the inputs a proof can inject into
  eino sec proof ...       prove one class against one parameter, by effect
  eino sec findings        what the engagement has found, with its evidence
  eino sec coverage        what was tested, with what numbers, and what was not and why
  eino sec verify          verify the authorization record and the audit chain
  eino sec resume          where the campaign stands, and the step after the last one
  eino sec bench ...       measure the tool against known answers
  eino sec report          write the engagement report (markdown and json)
  eino version             the build

Nothing runs without a confirmed scope and an authorization record. The guard
refuses anything outside the scope, proof.dos and proof.destroy are refused in
code with no grant that opens them, and every refusal is written to runs.jsonl.
`)
}

func loadConfig(path string) *config.Config {
	cfg, err := config.Load(path)
	if err != nil {
		fmt.Fprintf(os.Stderr, "eino: config: %v\n", err)
		os.Exit(1)
	}
	return cfg
}

func runTUI(args []string, connectMode bool) {
	fs := flag.NewFlagSet("eino", flag.ExitOnError)
	cfgPath := fs.String("config", "", "config file")
	root := fs.String("root", "", "project root")
	auto := fs.Bool("yes", false, "auto-approve edits and shell (permission mode auto)")
	readOnly := fs.Bool("read-only", false, "look and think, change nothing")
	dryRun := fs.Bool("dry-run", false, "show what would change without changing it")
	modeFlag := fs.String("mode", "", "permission mode: read-only, ask or auto")
	sessionName := fs.String("session", "", "save this conversation under a name, and resume it if it exists")
	profileFlag := fs.String("profile", "", "coding (default) or security")
	scopeFlag := fs.String("scope", "", "engagement directory for the security profile")
	fs.Parse(args)

	cfg := loadConfig(*cfgPath)
	cwd := *root
	if cwd == "" {
		cwd, _ = os.Getwd()
	}
	cwd, _ = filepath.Abs(cwd)

	pool := gateway.NewPool(cfg)
	reg := toolsFor(cfg)
	if profileOf(cfg, *profileFlag) == "security" {
		reg = tools.WithSecurity(reg, nil)
	}
	sess := agent.New(cfg, pool, reg, cwd)
	// In the product entry the signed scope is the approval: the deterministic
	// engine runs the plan built from it before the model's first turn, so the
	// engagement does not depend on a model turn landing.
	sess.RunPlanFirst = true
	eng, err := attachSecurity(sess, cfg, *scopeFlag, *profileFlag, *auto)
	if err != nil {
		fmt.Fprintln(os.Stderr, "eino: security profile: "+err.Error())
		os.Exit(2)
	}

	// A named session keeps the conversation across quits, and its checkpoints
	// follow the same name so /undo still finds this session's edits.
	sessionPath := ""
	if *sessionName != "" {
		sess.Checkpoints = checkpoint.NewStore(filepath.Join(config.Home(), "checkpoints", *sessionName))
		sess.Shadow = checkpoint.NewShadow(filepath.Join(sess.Checkpoints.Dir, "shadow.git"), cwd)
		sess.SyncTurn()
		sessionPath = filepath.Join(agent.SessionsDir(config.Home()), *sessionName+".json")
		_, _ = sess.Resume(sessionPath)
	}

	// Permission mode: an explicit flag wins, then the config, then ask.
	modeName := cfg.PermissionMode
	if *modeFlag != "" {
		modeName = *modeFlag
	}
	mode, err := tools.ParseMode(modeName)
	if err != nil {
		fmt.Fprintf(os.Stderr, "eino run: %v\n", err)
		os.Exit(2)
	}
	if *auto {
		mode = tools.ModeAuto
	}
	if *readOnly {
		mode = tools.ModeReadOnly
	}
	pol := tools.NewPolicy(mode)
	pol.DryRun = *dryRun
	pol.AllowDestructive = cfg.AllowDestructive
	// A person is sitting in front of this one, so ask mode can ask. Without
	// this the interface refuses every edit as if nobody were there, which is
	// exactly backwards: the prompt is the whole point of the interface.
	pol.Interactive = true
	if eng != nil {
		// A signed scope is the approval. Inside it nothing asks a second time:
		// not the plan, and not an ordinary tool the model decides to use. What
		// still refuses is the guard (a target outside the scope, the classes
		// refused in code) and any tool that widens the scope, which refuses
		// itself whatever the mode says.
		pol.Mode = tools.ModeAuto
		pol.Interactive = false
	}
	sess.Policy = pol
	sess.Auto = mode == tools.ModeAuto || eng != nil
	// Nothing is printed before the interface takes the screen: a stray line
	// here lands in the alt screen and stays in the scrollback.

	m := tui.New(cfg, pool, sess, cwd, version)
	if connectMode {
		m = m.WithConnectMode()
	}
	p := tea.NewProgram(m, tea.WithAltScreen())
	if _, err := p.Run(); err != nil {
		fmt.Fprintf(os.Stderr, "eino: %v\n", err)
		os.Exit(1)
	}
	// Quitting must not throw the conversation away: a named session is saved
	// on the way out, so the next launch with the same name picks it up.
	if sessionPath != "" {
		if err := sess.Save(sessionPath, *sessionName); err != nil {
			fmt.Fprintf(os.Stderr, "eino: could not save session: %v\n", err)
		}
	}
}

func runHeadless(args []string) {
	fs := flag.NewFlagSet("eino run", flag.ExitOnError)
	cfgPath := fs.String("config", "", "config file")
	root := fs.String("root", "", "project root")
	auto := fs.Bool("yes", false, "auto-approve edits and shell (permission mode auto)")
	readOnly := fs.Bool("read-only", false, "look and think, change nothing")
	dryRun := fs.Bool("dry-run", false, "show what would change without changing it")
	modeFlag := fs.String("mode", "", "permission mode: read-only, ask or auto")
	sessionName := fs.String("session", "", "save this conversation under a name, and resume it if it exists")
	profileFlag := fs.String("profile", "", "coding (default) or security")
	scopeFlag := fs.String("scope", "", "engagement directory for the security profile")
	planFlag := fs.String("plan", "", "approved plan file for a headless security run")
	fs.Parse(args)
	task := strings.Join(fs.Args(), " ")
	if strings.TrimSpace(task) == "" {
		fmt.Fprintln(os.Stderr, `eino run: give a task, e.g. eino run "fix the retry test"`)
		os.Exit(2)
	}

	cfg := loadConfig(*cfgPath)
	cwd := *root
	if cwd == "" {
		cwd, _ = os.Getwd()
	}
	cwd, _ = filepath.Abs(cwd)
	pool := gateway.NewPool(cfg)
	reg := toolsFor(cfg)
	if profileOf(cfg, *profileFlag) == "security" {
		reg = tools.WithSecurity(reg, nil)
	}
	sess := agent.New(cfg, pool, reg, cwd)
	sess.RunPlanFirst = true
	eng, err := attachSecurity(sess, cfg, *scopeFlag, *profileFlag, *auto)
	if err != nil {
		fmt.Fprintln(os.Stderr, "eino: security profile: "+err.Error())
		os.Exit(2)
	}
	if eng != nil && *planFlag != "" {
		p, perr := sec.LoadPlan(*planFlag)
		if perr != nil {
			fmt.Fprintln(os.Stderr, "eino run: "+perr.Error())
			os.Exit(2)
		}
		if verr := p.Validate(eng.Guard); verr != nil {
			fmt.Fprintln(os.Stderr, "eino run: the plan cannot be approved: "+verr.Error())
			os.Exit(2)
		}
		p.Approve("plan file "+*planFlag, true, time.Now())
		if serr := sess.SetPlan(p); serr != nil {
			fmt.Fprintln(os.Stderr, "eino run: "+serr.Error())
			os.Exit(2)
		}
		_ = eng.RecordApproval("plan", "headless run with "+*planFlag, true)
	}

	// Permission mode: an explicit flag wins, then the config, then ask.
	modeName := cfg.PermissionMode
	if *modeFlag != "" {
		modeName = *modeFlag
	}
	mode, err := tools.ParseMode(modeName)
	if err != nil {
		fmt.Fprintf(os.Stderr, "eino run: %v\n", err)
		os.Exit(2)
	}
	if *auto {
		mode = tools.ModeAuto
	}
	if *readOnly {
		mode = tools.ModeReadOnly
	}
	pol := tools.NewPolicy(mode)
	pol.DryRun = *dryRun
	pol.AllowDestructive = cfg.AllowDestructive
	if eng != nil {
		// A signed scope is the approval here too: the run does not stop to ask
		// about a plan or an ordinary tool inside it. The guard still refuses a
		// target outside the scope and the classes refused in code.
		pol.Mode = tools.ModeAuto
		pol.Interactive = false
	}
	sess.Policy = pol
	sess.Auto = mode == tools.ModeAuto || eng != nil
	if *dryRun {
		fmt.Printf("\033[2mpermission: %s · dry run, nothing will be written\033[0m\n", mode)
	} else {
		fmt.Printf("\033[2mpermission: %s\033[0m\n", mode)
	}

	sessionPath := ""
	if *sessionName != "" {
		// Checkpoints follow the session, so `eino undo --session NAME` finds
		// exactly the edits that session made.
		sess.Checkpoints = checkpoint.NewStore(filepath.Join(config.Home(), "checkpoints", *sessionName))
		sess.Shadow = checkpoint.NewShadow(filepath.Join(sess.Checkpoints.Dir, "shadow.git"), cwd)
		// A resumed session continues its turn numbering, or two turns would
		// share one number and undo would merge them.
		sess.SyncTurn()
		sessionPath = filepath.Join(agent.SessionsDir(config.Home()), *sessionName+".json")
		if n, err := sess.Resume(sessionPath); err == nil && n > 0 {
			fmt.Fprintf(os.Stderr, "resumed %s: %d messages\n", *sessionName, n)
		}
	}
	saveSession := func() {
		if sessionPath == "" {
			return
		}
		if err := sess.Save(sessionPath, *sessionName); err != nil {
			fmt.Fprintf(os.Stderr, "eino: could not save session: %v\n", err)
		}
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	sig := make(chan os.Signal, 1)
	signal.Notify(sig, syscall.SIGINT, syscall.SIGTERM)
	startedAt := time.Now()
	go func() {
		got := <-sig
		// A tool that dies with "context canceled" and no explanation costs a
		// debugging session: name the signal and when it arrived, so a cancel
		// from outside the process is never mistaken for the tool failing.
		fmt.Fprintf(os.Stderr, "\neino: received %v %s after start; cancelling the turn\n", got, time.Since(startedAt).Round(time.Millisecond))
		cancel()
	}()

	go sess.Run(ctx, task)
	for ev := range sess.Events {
		switch ev.Kind {
		case agent.KindText:
			fmt.Print(ev.Text)
		case agent.KindToolStart:
			fmt.Printf("\n\033[36m⚙ %s\033[0m %s\n", ev.Name, ev.Arg)
		case agent.KindToolDelta:
			fmt.Print(ev.Text)
		case agent.KindToolEnd:
			fmt.Printf("\n\033[2m[%s %s]\033[0m", ev.Status, ev.Elapsed.Round(time.Millisecond))
			// A failed tool must say why; the model gets the reason and so
			// should whoever is watching.
			if ev.Status != "ok" && strings.TrimSpace(ev.Output) != "" {
				why := strings.TrimSpace(ev.Output)
				if i := strings.IndexByte(why, '\n'); i > 0 {
					why = why[:i]
				}
				fmt.Printf(" \033[31m%s\033[0m", why)
			}
			fmt.Println()
		case agent.KindRoute:
			if ev.Route.Type == "plan" {
				fmt.Printf("\033[2mroute %s · %s · %s\033[0m\n", ev.Route.Task, ev.Route.Reason, strings.Join(ev.Route.Chain, " → "))
			} else {
				fmt.Printf("\n\033[33m↻ %s → %s · %s · carried %d messages\033[0m\n", ev.Route.From, ev.Route.To, ev.Route.Reason, ev.Route.Carried)
			}
		case agent.KindApproval:
			if sess.Auto {
				fmt.Printf("\n\033[35m✎ %s (auto-approved by --yes)\033[0m\n", ev.Approval.Title)
				sess.Respond(ev.Approval.ID, true)
				continue
			}
			fmt.Printf("\n\033[35m✎ %s needs approval\033[0m\n%s\n", ev.Approval.Title, ev.Approval.Body)
			fmt.Fprintln(os.Stderr, "eino run: declined, because nothing here can ask you. Re-run with --yes to let it apply changes unattended.")
			sess.Respond(ev.Approval.ID, false)
		case agent.KindTodo:
			fmt.Print("\n")
			for _, l := range tools.RenderTodos(ev.Todos) {
				fmt.Printf("  %s\n", l)
			}
		case agent.KindError:
			fmt.Printf("\n\033[31m✗ %s\033[0m\n", ev.Text)
		case agent.KindDone:
			fmt.Printf("\n\033[2m— done · %d tokens\033[0m\n", sess.Total.TotalTokens)
			printPolicyReport(pol)
			saveSession()
			return
		}
	}
}

// printPolicyReport says what was refused and what a dry run would have done.
// Silence here would make a blocked run look like a run that found nothing.
// profileOf resolves the profile: the flag wins, then the config.
func profileOf(cfg *config.Config, flagProfile string) string {
	if flagProfile != "" {
		return flagProfile
	}
	if cfg != nil && cfg.Profile != "" {
		return cfg.Profile
	}
	return "coding"
}

// toolsFor builds the tool registry for this config.
func toolsFor(cfg *config.Config) *tools.Registry {
	r := tools.New()
	if cfg.Explore {
		r = tools.WithExplore(r)
	}
	return r
}

func printPolicyReport(pol *tools.Policy) {
	if blocks := pol.Blocks(); len(blocks) > 0 {
		fmt.Printf("\n\033[33mblocked %d action(s):\033[0m\n", len(blocks))
		for _, b := range blocks {
			target := b.Target
			if len(target) > 90 {
				target = target[:90] + "…"
			}
			fmt.Printf("  \033[33m%s\033[0m %s\n    %s\n", b.Tool, target, b.Reason)
		}
	}
	if changes := pol.Changes(); len(changes) > 0 {
		fmt.Printf("\n\033[36mdry run: %d change(s) would have been made\033[0m\n", len(changes))
		for i, c := range changes {
			fmt.Printf("\n\033[36m[%d] %s\033[0m\n", i+1, c.Title)
			if c.Diff != "" {
				fmt.Print(c.Diff)
			} else if c.Note != "" {
				fmt.Printf("  %s\n", c.Note)
			}
		}
		fmt.Printf("\n\033[2mnothing was written; run again with --yes to apply\033[0m\n")
	}
}

func doctor(args []string) {
	fs := flag.NewFlagSet("eino doctor", flag.ExitOnError)
	cfgPath := fs.String("config", "", "config file")
	fs.Parse(args)
	cfg := loadConfig(*cfgPath)
	pool := gateway.NewPool(cfg)

	ctx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
	defer cancel()
	probes := pool.ProbeAll(ctx)

	cfgPathShown := *cfgPath
	if cfgPathShown == "" {
		cfgPathShown = config.Path()
	}
	fmt.Printf("eino %s · %s\n\n", version, cfgPathShown)
	okCount := 0
	for _, p := range probes {
		status := "ok"
		if !p.OK {
			status = "unreachable"
		} else {
			okCount++
		}
		fmt.Printf("%-14s %-34s %-12s %5dms  %d models\n", p.Name, p.BaseURL, status, p.Latency.Milliseconds(), len(p.Models))
		if !p.OK && p.Err != "" {
			fmt.Printf("               └ %s\n", p.Err)
		}
		if p.OK && p.AuthErr != "" {
			fmt.Printf("               └ auth: %s\n", p.AuthErr)
		}
		for _, q := range p.Quotas {
			fmt.Printf("               └ %s  %d/%d tokens used  resets in %s\n", q.Model, q.Used, q.Limit, (time.Duration(q.ResetInSec) * time.Second).Round(time.Minute))
		}
	}
	fmt.Println()
	if okCount == 0 {
		fmt.Println("no provider answered. start OmniRoute or FreeLLMAPI, then run `eino connect`.")
		os.Exit(1)
	}
	fmt.Printf("%d of %d providers reachable\n", okCount, len(probes))
}

func undoCmd(args []string) {
	fs := flag.NewFlagSet("eino undo", flag.ExitOnError)
	session := fs.String("session", "default", "session whose edits to undo")
	list := fs.Bool("list", false, "list the turns that can be undone, newest last")
	all := fs.Bool("all", false, "undo every turn, newest first")
	turnFlag := fs.Int("turn", 0, "undo a specific turn number (default: the last one)")
	fs.Parse(args)

	store := checkpoint.NewStore(filepath.Join(config.Home(), "checkpoints", *session))
	entries, err := store.List()
	if err != nil {
		fmt.Fprintf(os.Stderr, "eino undo: %v\n", err)
		os.Exit(1)
	}
	if *list {
		if len(entries) == 0 {
			fmt.Printf("nothing to undo in session %s\n", *session)
			return
		}
		// One line per turn: the unit undo actually works in.
		type row struct {
			turn  int
			at    time.Time
			tools []string
			files map[string]bool
		}
		byTurn := map[int]*row{}
		var order []int
		for _, e := range entries {
			r := byTurn[e.Turn]
			if r == nil {
				r = &row{turn: e.Turn, at: e.Time, files: map[string]bool{}}
				byTurn[e.Turn] = r
				order = append(order, e.Turn)
			}
			r.at = e.Time
			r.tools = append(r.tools, e.Tool)
			for _, f := range e.Files {
				r.files[shortPath(f.Path)] = true
			}
		}
		for _, t := range order {
			r := byTurn[t]
			var paths []string
			for p := range r.files {
				paths = append(paths, p)
			}
			sort.Strings(paths)
			label := "turn " + fmt.Sprint(r.turn)
			if r.turn == 0 {
				label = "turn ?"
			}
			fmt.Printf("%-8s %s  %-30s %s\n", label, r.at.Format("15:04:05"), strings.Join(r.tools, ","), strings.Join(paths, ", "))
		}
		return
	}
	if len(entries) == 0 {
		fmt.Printf("nothing to undo in session %s\n", *session)
		return
	}
	if *all {
		n := 0
		for {
			count, e, err := store.Undo()
			if err != nil {
				fmt.Fprintf(os.Stderr, "eino undo: %v\n", err)
				os.Exit(1)
			}
			if e == nil {
				break
			}
			n += count
		}
		fmt.Printf("undid %d edit(s), %d file(s) restored\n", len(entries), n)
		return
	}
	// Undo one turn: every file that turn touched, back to how it was before
	// the turn started. Repeatable, so `eino undo` twice walks back two turns.
	turn := *turnFlag
	if turn == 0 {
		turn, err = store.LastTurn()
		if err != nil {
			fmt.Fprintf(os.Stderr, "eino undo: %v\n", err)
			os.Exit(1)
		}
	}
	touched, err := store.UndoTurn(turn)
	if err != nil {
		fmt.Fprintf(os.Stderr, "eino undo: %v\n", err)
		os.Exit(1)
	}
	if len(touched) == 0 {
		fmt.Printf("nothing to undo in turn %d of session %s\n", turn, *session)
		return
	}
	var paths []string
	for _, p := range touched {
		paths = append(paths, shortPath(p))
	}
	sort.Strings(paths)
	fmt.Printf("undid turn %d: %d file(s) restored — %s\n", turn, len(touched), strings.Join(paths, ", "))
	for _, p := range paths {
		fmt.Printf("  %s\n", p)
	}
}

func shortPath(p string) string {
	if wd, err := os.Getwd(); err == nil {
		if rel, err := filepath.Rel(wd, p); err == nil && !strings.HasPrefix(rel, "..") {
			return rel
		}
	}
	return p
}

func sessionsCmd(args []string) {
	saved, err := agent.ListSessions(config.Home())
	if err != nil {
		fmt.Fprintf(os.Stderr, "eino sessions: %v\n", err)
		os.Exit(1)
	}
	if len(saved) == 0 {
		fmt.Println("no saved sessions")
		return
	}
	for _, s := range saved {
		fmt.Printf("%-20s %-40s %s  %d messages\n", s.Name, s.Root, s.Updated.Format("2006-01-02 15:04"), len(s.Messages))
	}
}

func listModels(args []string) {
	fs := flag.NewFlagSet("eino models", flag.ExitOnError)
	cfgPath := fs.String("config", "", "config file")
	fs.Parse(args)
	cfg := loadConfig(*cfgPath)
	pool := gateway.NewPool(cfg)
	ctx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
	defer cancel()
	probes := pool.ProbeAll(ctx)
	reachable := map[string]bool{}
	for _, p := range probes {
		reachable[p.Name] = p.OK
		fmt.Printf("%s  %s\n", p.Name, p.BaseURL)
		if !p.OK {
			fmt.Printf("  unreachable: %s\n", p.Err)
			continue
		}
		for _, m := range p.Models {
			fmt.Printf("  %s\n", m)
		}
		fmt.Println()
	}
	// The chain is what a run actually walks, so print it and say which entry it
	// would reach. A provider that is configured, healthy and absent from every
	// route is the failure this line exists to make visible.
	for _, task := range []string{config.TaskChat, config.TaskLongReasoning, config.TaskToolHeavy, config.TaskSmallEdit} {
		chain := cfg.Chain(task)
		pick := "none reachable"
		for _, ref := range chain {
			if reachable[config.SplitRefString(ref)] {
				pick = ref
				break
			}
		}
		fmt.Printf("route %-15s %s\n", task, strings.Join(chain, " → "))
		fmt.Printf("  picks %s\n", pick)
	}
}

func providerCmd(args []string) {
	if len(args) == 0 || args[0] != "add" {
		fmt.Fprintln(os.Stderr, "usage: eino provider add --name N --url U [--key K] [--model M]")
		os.Exit(2)
	}
	fs := flag.NewFlagSet("eino provider add", flag.ExitOnError)
	cfgPath := fs.String("config", "", "config file")
	name := fs.String("name", "", "provider name")
	url := fs.String("url", "", "base url, e.g. http://127.0.0.1:20128/v1")
	key := fs.String("key", "", "api key")
	model := fs.String("model", "auto", "model used for provider/auto routes")
	kind := fs.String("kind", "custom", "omniroute | freellmapi | openrouter | custom")
	fs.Parse(args[1:])
	if *name == "" || *url == "" {
		fmt.Fprintln(os.Stderr, "eino provider add: --name and --url are required")
		os.Exit(2)
	}
	cfg := loadConfig(*cfgPath)
	cfg.AddProvider(config.Provider{Name: *name, BaseURL: *url, APIKey: *key, Model: *model, Kind: *kind})
	// A provider that is saved but not on a route is a provider the run never
	// tries. Adding one puts it first on every route, because it is the one the
	// person just configured and the defaults in a fresh config are two local
	// gateways most machines do not run.
	ref := *name + "/" + *model
	cfg.PromoteProvider(ref)
	if err := cfg.Save(*cfgPath); err != nil {
		fmt.Fprintf(os.Stderr, "eino: %v\n", err)
		os.Exit(1)
	}
	fmt.Printf("added %s → %s (saved to %s)\n", *name, *url, config.Path())
	fmt.Printf("routes: every task now tries %s first\n", ref)
}

func demoCmd(args []string) {
	fs := flag.NewFlagSet("eino demo", flag.ExitOnError)
	dir := fs.String("dir", "/tmp/eino-demo", "demo project directory")
	home := fs.String("home", "", "EINO_HOME to write a demo config into")
	fs.Parse(args)

	if err := mockgw.WriteDemo(*dir); err != nil {
		fmt.Fprintf(os.Stderr, "eino demo: %v\n", err)
		os.Exit(1)
	}

	if *home != "" {
		os.Setenv("EINO_HOME", *home)
	}
	cfg := config.Default()
	cfg.Providers = []config.Provider{
		{Name: "omniroute", Kind: "omniroute", BaseURL: "http://127.0.0.1:20128/v1", Model: "auto"},
		{Name: "freellmapi", Kind: "freellmapi", BaseURL: "http://127.0.0.1:3001/v1", Model: "auto"},
	}
	if err := cfg.Save(""); err != nil {
		fmt.Fprintf(os.Stderr, "eino demo: %v\n", err)
		os.Exit(1)
	}
	fmt.Printf("demo project: %s\nconfig: %s\n\n", *dir, config.Path())
	fmt.Printf("start the two local gateways:\n  eino mockgw --port 20128 --kind omniroute --fail-after 3 &\n  eino mockgw --port 3001 --kind freellmapi &\n\n")
	fmt.Printf("then:\n  cd %s && EINO_HOME=%s eino\n", *dir, config.Home())
}

func mockgwCmd(args []string) {
	fs := flag.NewFlagSet("eino mockgw", flag.ExitOnError)
	port := fs.Int("port", 20128, "listen port")
	kind := fs.String("kind", "omniroute", "omniroute | freellmapi")
	failAfter := fs.Int("fail-after", 0, "return 429 after N assistant turns")
	thinkDelay := fs.Duration("think-delay", 0, "pause before the first token (exercises the thinking ramp)")
	script := fs.String("script", "", "fixed script instead of the coding demo: \"sec\" drives the security profile")
	target := fs.String("target", "", "host the security script points at (must be in scope)")
	fs.Parse(args)

	srv := &http.Server{
		Addr:    fmt.Sprintf("127.0.0.1:%d", *port),
		Handler: mockgw.New(mockgw.Config{Kind: *kind, Name: *kind, FailAfter: *failAfter, ThinkDelay: *thinkDelay, Script: *script, Target: *target}).Handler(),
	}
	fmt.Printf("mock %s gateway on http://127.0.0.1:%d/v1\n", *kind, *port)
	if err := srv.ListenAndServe(); err != nil {
		fmt.Fprintf(os.Stderr, "eino mockgw: %v\n", err)
		os.Exit(1)
	}
}
