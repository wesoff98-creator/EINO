package main

import (
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/charmbracelet/lipgloss"
	"github.com/wesoff98-creator/eino/internal/config"
	"github.com/wesoff98-creator/eino/internal/secui"
	"github.com/muesli/termenv"
)

// secUI draws the security console. The screens are pure functions of the
// engagement's records, so the same frame can be rendered to a terminal, to a
// file, or in a test at any size.
func secUI(args []string) {
	fs := flag.NewFlagSet("eino sec ui", flag.ExitOnError)
	dir := scopeDirFlag(fs)
	screen := fs.String("screen", "run", "which screen to draw: engagements, run, finding, scope or export")
	root := fs.String("root", "", "directory holding engagement directories (default: the EINO home's sec/)")
	id := fs.String("id", "", "finding to open, by id (default: the newest)")
	render := fs.String("render", "", "draw one frame at WxH and exit, for example 80x24")
	fs.Parse(flagsFirst(fs, args))

	w, h := 0, 0
	if strings.TrimSpace(*render) != "" {
		var err error
		w, h, err = parseSize(*render)
		if err != nil {
			die(2, "eino sec ui: "+err.Error())
		}
		// A frame written to a pipe would lose its colours without this, and the
		// colours are part of what the screen is.
		lipgloss.SetColorProfile(termenv.ANSI256)
	}
	if w == 0 || h == 0 {
		w, h = 80, 24
	}

	r := *root
	if r == "" {
		r = filepath.Join(config.Home(), "sec")
	}
	if strings.TrimSpace(*dir) == "" && (*screen == "engagements") {
		// The list is the whole point of that screen: it does not need an
		// engagement open to draw it.
		if strings.TrimSpace(*render) == "" {
			if err := secui.RunApp(r, ""); err != nil {
				die(1, "eino sec ui: "+err.Error())
			}
			return
		}
		fmt.Println(secui.RenderEngagements(secui.LoadEngagements(r), 0, w, h))
		os.Exit(0)
	}

	d, err := resolveDir(*dir)
	if err != nil {
		die(1, "eino sec ui: "+err.Error())
	}

	if strings.TrimSpace(*render) == "" {
		// No --render means a person is at a terminal: hand them the keys.
		if err := secui.RunApp(r, d); err != nil {
			die(1, "eino sec ui: "+err.Error())
		}
		return
	}
	switch *screen {
	case "scope", "export":
		// A draft has no guard and no chain, and these two screens are the ones
		// that have to work before a scope is signed.
		if *screen == "scope" {
			sv, serr := secui.LoadScope(d)
			if serr != nil {
				die(1, "eino sec ui: "+serr.Error())
			}
			fmt.Println(secui.RenderScope(sv, w, h))
			os.Exit(0)
		}
		ev, eerr := secui.LoadExport(d)
		if eerr != nil {
			die(1, "eino sec ui: "+eerr.Error())
		}
		fmt.Println(secui.RenderExport(ev, w, h))
		os.Exit(0)
	}

	c, err := secui.Load(d)
	if err != nil {
		die(1, "eino sec ui: "+err.Error())
	}

	switch *screen {
	case "run":
		fmt.Println(secui.RenderRun(c, w, h))
	case "finding":
		f, ferr := c.Finding(*id)
		if ferr != nil {
			die(1, "eino sec ui: "+ferr.Error())
		}
		fmt.Println(secui.RenderFinding(c, f, w, h))
	case "scope":
		sv, serr := secui.LoadScope(d)
		if serr != nil {
			die(1, "eino sec ui: "+serr.Error())
		}
		fmt.Println(secui.RenderScope(sv, w, h))
	case "export":
		ev, eerr := secui.LoadExport(d)
		if eerr != nil {
			die(1, "eino sec ui: "+eerr.Error())
		}
		fmt.Println(secui.RenderExport(ev, w, h))
	case "engagements":
		fmt.Println(secui.RenderEngagements(secui.LoadEngagements(r, d), 0, w, h))
	default:
		die(2, "eino sec ui: --screen is engagements, run, finding, scope or export")
	}
	if strings.TrimSpace(*render) != "" {
		os.Exit(0)
	}
}

// parseSize reads WxH, the shape an operator types.
func parseSize(s string) (int, int, error) {
	parts := strings.SplitN(strings.ToLower(strings.TrimSpace(s)), "x", 2)
	if len(parts) != 2 {
		return 0, 0, fmt.Errorf("--render takes WxH, for example 80x24")
	}
	w, err1 := strconv.Atoi(parts[0])
	h, err2 := strconv.Atoi(parts[1])
	if err1 != nil || err2 != nil || w < 40 || h < 10 {
		return 0, 0, fmt.Errorf("--render takes WxH with at least 40x10, for example 80x24")
	}
	return w, h, nil
}
