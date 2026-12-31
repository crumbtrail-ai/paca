//go:build ignore

// crumbtrail_build.go: what a check's build of a Go app needs so that the check knows which files each request ran, which changed lines, and which request a call
// to an outside service is made for. Nothing is added to the app: Go counts which functions run, and its own `-overlay` puts
// files_ran.go.txt beside net/http in this one build.
//
//	go run crumbtrail_build.go FOLDER -o app ./cmd/app
//
// is `go build -o app ./cmd/app` with that, run where the app's go.mod is. FOLDER is made and has to stay while the app runs. Go 1.20 or later.
// Never use it for a build that goes live.
package main

import (
	"encoding/json"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"unicode"
)

func must(err error) {
	if err != nil {
		fmt.Fprintln(os.Stderr, "crumbtrail_build:", err)
		os.Exit(1)
	}
}

func ask(args ...string) string {
	out, err := exec.Command("go", args...).Output()
	must(err)
	return strings.TrimSpace(string(out))
}

// decl is a constant, shared value or type of a package.
type decl struct{ pkg, name string }

type file struct {
	path    string
	pkg     string
	imports map[string]string
	uses    map[decl]bool // by its functions
}

// needs says of which other files each file of the module uses a constant, a shared value or a type, by name alone: a name that two things
// share counts for both.
func needs(module, dir string, lines map[string]code) map[string][]string {
	var files []*file
	where := map[decl]string{}
	inner := map[decl]map[decl]bool{}
	set := token.NewFileSet()
	must(filepath.WalkDir(dir, func(path string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			if name := d.Name(); path != dir && (strings.HasPrefix(name, ".") || strings.HasPrefix(name, "_") || name == "vendor" || name == "node_modules" || name == "testdata") {
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
			return nil
		}
		tree, err := parser.ParseFile(set, path, nil, parser.SkipObjectResolution)
		if err != nil {
			return nil
		}
		lines[path] = codeOf(set, tree)
		under, _ := filepath.Rel(dir, filepath.Dir(path))
		pkg := module
		if under != "." {
			pkg += "/" + filepath.ToSlash(under)
		}
		one := &file{path: path, pkg: pkg, imports: map[string]string{}, uses: map[decl]bool{}}
		for _, i := range tree.Imports {
			at, _ := strconv.Unquote(i.Path.Value)
			name := at[strings.LastIndex(at, "/")+1:]
			if i.Name != nil {
				name = i.Name.Name
			}
			one.imports[name] = at
		}
		used := func(n ast.Node, by map[decl]bool) {
			ast.Inspect(n, func(n ast.Node) bool {
				switch n := n.(type) {
				case *ast.SelectorExpr:
					if x, ok := n.X.(*ast.Ident); ok && one.imports[x.Name] != "" {
						by[decl{one.imports[x.Name], n.Sel.Name}] = true
						return false
					}
				case *ast.Ident:
					by[decl{pkg, n.Name}] = true
				}
				return true
			})
		}
		for _, top := range tree.Decls {
			switch top := top.(type) {
			case *ast.FuncDecl:
				used(top, one.uses)
			case *ast.GenDecl:
				for _, spec := range top.Specs {
					var names []*ast.Ident
					switch spec := spec.(type) {
					case *ast.ValueSpec:
						names = spec.Names
					case *ast.TypeSpec:
						names = []*ast.Ident{spec.Name}
					}
					for _, name := range names {
						at := decl{pkg, name.Name}
						where[at], inner[at] = path, map[decl]bool{}
						used(spec, inner[at])
					}
				}
			}
		}
		files = append(files, one)
		return nil
	}))
	out := map[string][]string{}
	for _, one := range files {
		seen, others := map[decl]bool{}, map[string]bool{}
		var follow func(map[decl]bool)
		follow = func(uses map[decl]bool) {
			for use := range uses {
				if at := where[use]; at != "" && !seen[use] {
					seen[use], others[at] = true, true
					follow(inner[use])
				}
			}
		}
		follow(one.uses)
		delete(others, one.path)
		for other := range others {
			out[one.path] = append(out[one.path], other)
		}
		sort.Strings(out[one.path])
	}
	return out
}

// code is where the bodies of a file's functions hold something that runs: the first name, number, text or word like return of each line, as line
// and column one after the other, and the name of each function by the line it begins at.
type code struct {
	At    []int
	Names map[int]string
}

func codeOf(set *token.FileSet, tree *ast.File) code {
	first, out := map[int]int{}, code{Names: map[int]string{}}
	at := func(line, column int) {
		if was, ok := first[line]; !ok || column < was {
			first[line] = column
		}
	}
	mark := func(n ast.Node) {
		from := set.PositionFor(n.Pos(), false)
		at(from.Line, from.Column)
		if text, ok := n.(*ast.BasicLit); ok && text.Kind == token.STRING {
			for i, part := range strings.Split(text.Value, "\n") {
				if i > 0 && strings.ContainsFunc(part, func(c rune) bool { return unicode.IsLetter(c) || unicode.IsDigit(c) }) {
					at(from.Line+i, 1)
				}
			}
		}
	}
	for _, top := range tree.Decls {
		of, ok := top.(*ast.FuncDecl)
		if !ok || of.Body == nil {
			continue
		}
		out.Names[set.PositionFor(of.Pos(), false).Line] = of.Name.Name
		ast.Inspect(of.Body, func(n ast.Node) bool {
			switch n := n.(type) {
			case *ast.Ident, *ast.BasicLit, *ast.ReturnStmt, *ast.BranchStmt, *ast.GoStmt, *ast.DeferStmt, *ast.SelectStmt:
				mark(n)
			case *ast.FuncType:
				return false // what a function takes and gives
			}
			return true
		})
	}
	for line, column := range first {
		out.At = append(out.At, line, column)
	}
	return out
}

func main() {
	if len(os.Args) < 3 {
		must(fmt.Errorf("name a folder, and then what go build is given"))
	}
	out, err := filepath.Abs(os.Args[1])
	must(err)
	must(os.MkdirAll(out, 0o755))
	_, me, _, _ := runtime.Caller(0)
	module, dir := ask("list", "-m", "-f", "{{.Path}}"), ask("list", "-m", "-f", "{{.Dir}}")
	// Go lets nothing be put beside itself where it lies among the modules it fetched: another way there is no such place.
	root := filepath.Join(out, "go")
	_ = os.Remove(root)
	must(os.Symlink(ask("env", "GOROOT"), root))
	replace := map[string]string{}
	instead := func(name, was, now string) bool {
		file := filepath.Join(root, "src", "net", "http", name)
		text, err := os.ReadFile(file)
		must(err)
		if strings.Count(string(text), was) != 1 {
			return false
		}
		replace[file] = filepath.Join(out, name)
		must(os.WriteFile(replace[file], []byte(strings.Replace(string(text), was, now, 1)), 0o644))
		return true
	}
	if !instead("server.go", "\n\thandler.ServeHTTP(rw, req)\n}\n", "\n\tcrumbtrailServe(handler, rw, req)\n}\n") {
		must(fmt.Errorf("this version of Go serves requests in another way: build without it"))
	}
	if !instead("transport.go", "\n\t\tcm.proxyURL, err = t.Proxy(treq.Request)\n", "\n\t\tcm.proxyURL, err = t.Proxy(treq.Request)\n\t\tcm.proxyURL = crumbtrailCaller(treq.Request, cm.proxyURL)\n") {
		fmt.Fprintln(os.Stderr, "crumbtrail_build: this version of Go makes calls in another way: a check cannot tell which request made one")
	}
	hook, err := os.ReadFile(filepath.Join(filepath.Dir(me), "files_ran.go.txt"))
	must(err)
	must(os.WriteFile(filepath.Join(out, "files_ran.go"), []byte(strings.Replace(string(hook), "CRUMBTRAIL_BUILT", strconv.Quote(out), 1)), 0o644))
	lines := map[string]code{}
	told, err := json.Marshal(map[string]any{"module": module, "dir": dir, "needs": needs(module, dir, lines), "lines": lines})
	must(err)
	must(os.WriteFile(filepath.Join(out, "needs.json"), told, 0o644))
	replace[filepath.Join(root, "src", "net", "http", "crumbtrail_files_ran.go")] = filepath.Join(out, "files_ran.go")
	overlay, err := json.Marshal(map[string]any{"Replace": replace})
	must(err)
	must(os.WriteFile(filepath.Join(out, "overlay.json"), overlay, 0o644))
	build := exec.Command(filepath.Join(root, "bin", "go"), append([]string{"build", "-overlay=" + filepath.Join(out, "overlay.json"), "-cover", "-covermode=atomic", "-coverpkg=" + module + "/..."}, os.Args[2:]...)...)
	build.Env = append(os.Environ(), "GOROOT="+root, "GOTOOLCHAIN=local")
	build.Stdout, build.Stderr = os.Stdout, os.Stderr
	if err := build.Run(); err != nil {
		os.Exit(1)
	}
}
