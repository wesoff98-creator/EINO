// Package repomap gives a model a cheap picture of a repository: which files
// matter and what they define, ranked by how much the rest of the code refers
// to them, under a hard byte budget.
//
// The point is orientation without reading. A model that can see the shape of
// the tree opens the two files that matter instead of listing directories and
// reading four files to find out where anything lives.
package repomap

import (
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

// Symbol is one named thing a file declares.
type Symbol struct {
	Name  string
	Score int
}

// File is one source file and what it declares, ranked.
type File struct {
	Path    string
	Lines   int
	Symbols []Symbol
	Score   int
}

// Map is the ranked repository picture.
type Map struct {
	Files []File
	// Total is how many Go files were scanned, including ones that did not fit
	// the budget. The difference tells the model what it is not seeing.
	Total int
}

type declared struct {
	file string
	name string
}

// Build scans root and ranks every Go file by how much the code refers to the
// symbols it declares.
func Build(root string) (*Map, error) {
	fset := token.NewFileSet()
	paths := []string{}
	err := filepath.Walk(root, func(p string, info os.FileInfo, err error) error {
		if err != nil {
			return nil
		}
		name := info.Name()
		if info.IsDir() {
			if p == root {
				return nil
			}
			if name == ".git" || name == "vendor" || name == "node_modules" || name == "testdata" || strings.HasPrefix(name, ".") {
				return filepath.SkipDir
			}
			return nil
		}
		if strings.HasSuffix(name, ".go") {
			paths = append(paths, p)
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	sort.Strings(paths)

	type parsed struct {
		path  string
		rel   string
		lines int
		decls []string
		refs  map[string]int
	}
	files := make([]parsed, 0, len(paths))
	// where maps a symbol name to the files that declare it.
	where := map[string][]string{}
	for _, p := range paths {
		af, err := parser.ParseFile(fset, p, nil, parser.SkipObjectResolution)
		if err != nil {
			continue
		}
		rel, err := filepath.Rel(root, p)
		if err != nil {
			rel = p
		}
		rel = filepath.ToSlash(rel)
		pf := parsed{path: p, rel: rel, lines: fset.Position(af.End()).Line, refs: map[string]int{}}
		for _, d := range af.Decls {
			switch d := d.(type) {
			case *ast.FuncDecl:
				name := d.Name.Name
				if d.Recv != nil && len(d.Recv.List) > 0 {
					name = receiverName(d.Recv.List[0].Type) + "." + name
				}
				pf.decls = append(pf.decls, name)
				where[name] = append(where[name], rel)
				// A method is referred to by its bare name at the call site, so
				// the reference count has to be found there too.
				if d.Recv != nil && name != d.Name.Name {
					where[d.Name.Name] = append(where[d.Name.Name], rel)
				}
			case *ast.GenDecl:
				for _, sp := range d.Specs {
					switch sp := sp.(type) {
					case *ast.TypeSpec:
						pf.decls = append(pf.decls, sp.Name.Name)
						where[sp.Name.Name] = append(where[sp.Name.Name], rel)
					case *ast.ValueSpec:
						for _, n := range sp.Names {
							if n.Name == "_" {
								continue
							}
							pf.decls = append(pf.decls, n.Name)
							where[n.Name] = append(where[n.Name], rel)
						}
					}
				}
			}
		}
		files = append(files, pf)
	}

	// One pass over every identifier in every file: a name used by other files
	// counts double, because that is what makes a file a hub.
	for i := range files {
		af, err := parser.ParseFile(fset, files[i].path, nil, parser.SkipObjectResolution)
		if err != nil {
			continue
		}
		ast.Inspect(af, func(n ast.Node) bool {
			id, ok := n.(*ast.Ident)
			if !ok {
				return true
			}
			if _, declared := where[id.Name]; !declared {
				return true
			}
			files[i].refs[id.Name]++
			return true
		})
	}

	out := &Map{Total: len(files)}
	for _, pf := range files {
		f := File{Path: pf.rel, Lines: pf.lines}
		for _, name := range pf.decls {
			bare := name
			if i := strings.LastIndex(name, "."); i >= 0 {
				bare = name[i+1:]
			}
			score := 0
			for _, ref := range files {
				n := ref.refs[name]
				if name != bare {
					n += ref.refs[bare]
				}
				if n == 0 {
					continue
				}
				if ref.rel == pf.rel {
					score += n / 2
				} else {
					score += n
				}
			}
			f.Symbols = append(f.Symbols, Symbol{Name: name, Score: score})
			f.Score += score
		}
		// Noise filter: a name nothing refers to, or a one-letter local, tells
		// the model nothing about where the code lives. A test file is a
		// consumer, not a hub, so it ranks lower than the same score in
		// package code.
		kept := f.Symbols[:0]
		for _, sym := range f.Symbols {
			if sym.Score <= 0 || len(sym.Name) < 2 {
				continue
			}
			kept = append(kept, sym)
		}
		f.Symbols = kept
		if strings.HasSuffix(f.Path, "_test.go") {
			f.Score = f.Score * 2 / 5
		}
		sort.SliceStable(f.Symbols, func(a, b int) bool { return f.Symbols[a].Score > f.Symbols[b].Score })
		out.Files = append(out.Files, f)
	}
	sort.SliceStable(out.Files, func(a, b int) bool { return out.Files[a].Score > out.Files[b].Score })
	return out, nil
}

func receiverName(e ast.Expr) string {
	switch t := e.(type) {
	case *ast.StarExpr:
		return receiverName(t.X)
	case *ast.Ident:
		return t.Name
	case *ast.IndexExpr:
		return receiverName(t.X)
	}
	return "?"
}

// Render draws the map under a byte budget. Files are added in rank order and
// the tail is dropped when it does not fit, because the header repeats the
// count and so has to be recomputed against whatever actually fit.
func (m *Map) Render(budget int, maxPerFile int) string {
	if budget <= 0 {
		budget = 1400
	}
	if maxPerFile <= 0 {
		maxPerFile = 5
	}
	lines := make([]string, 0, len(m.Files))
	for _, f := range m.Files {
		names := make([]string, 0, maxPerFile)
		for i, s := range f.Symbols {
			if i >= maxPerFile {
				break
			}
			names = append(names, s.Name)
		}
		line := "  " + f.Path
		if len(names) > 0 {
			line += ": " + strings.Join(names, ", ")
		}
		lines = append(lines, line)
	}

	// Two headers: the full one names the ranking, the short one exists so a
	// small budget still tells the model the tree is bigger than what it sees.
	full := func(n int) string {
		return "repo map (" + itoa(n) + " of " + itoa(m.Total) + " Go files, ranked by how much the code refers to them)\n"
	}
	short := func(n int) string {
		return "repo map (" + itoa(n) + " of " + itoa(m.Total) + " files)\n"
	}
	for n := len(lines); n > 0; n-- {
		for _, head := range []func(int) string{full, short} {
			h := head(n)
			body := strings.Join(lines[:n], "\n") + "\n"
			out := h + body
			if len(out) <= budget {
				return out
			}
		}
	}
	// Not even one file fits: say the count, if that fits, and nothing else.
	h := short(0)
	if len(h) <= budget {
		return h
	}
	return ""
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	var b []byte
	for n > 0 {
		b = append([]byte{byte('0' + n%10)}, b...)
		n /= 10
	}
	return string(b)
}
