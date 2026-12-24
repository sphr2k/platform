package main

import (
	"bytes"
	"embed"
	"fmt"
	"go/token"
	"os"
	"path/filepath"
	"strconv"

	"github.com/dave/dst"
	"github.com/dave/dst/decorator"
)

const (
	enginePackage   = "internal/deployment"
	upstreamAddress = "registry.terraform.io/savely-krasovsky/quadlet"
	address         = "registry.opentofu.org/sphr2k/quadlet"
)

//go:embed extensions/*.go.tmpl
var extensions embed.FS

func transform(root string) error {
	edits := []struct {
		path string
		edit func(*dst.File) error
	}{
		{"main.go", renameProvider},
		{enginePackage + "/apply.go", checkImagesBeforeChange},
		{enginePackage + "/units.go", explainFailedStart},
		{enginePackage + "/engine_test.go", acceptOurCommands},
	}
	outputs := make(map[string][]byte)
	for _, edit := range edits {
		path := filepath.Join(root, edit.path)
		body, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		file, err := decorator.Parse(body)
		if err != nil {
			return fmt.Errorf("%s: %w", edit.path, err)
		}
		if err := edit.edit(file); err != nil {
			return fmt.Errorf("%s: %w", edit.path, err)
		}
		var updated bytes.Buffer
		if err := decorator.Fprint(&updated, file); err != nil {
			return fmt.Errorf("%s: %w", edit.path, err)
		}
		outputs[path] = updated.Bytes()
	}

	for _, name := range []string{"agent.go", "agent_test.go"} {
		path := filepath.Join(root, enginePackage, "platform_"+name)
		if _, err := os.Lstat(path); !os.IsNotExist(err) {
			return fmt.Errorf("extension collides with %s", path)
		}
		body, err := extensions.ReadFile("extensions/" + name + ".tmpl")
		if err != nil {
			return err
		}
		outputs[path] = body
	}
	for path, body := range outputs {
		if err := os.WriteFile(path, body, 0o644); err != nil {
			return err
		}
	}
	return nil
}

// renameProvider keeps our build distinguishable from the upstream release.
func renameProvider(file *dst.File) error {
	changed := 0
	dst.Inspect(file, func(node dst.Node) bool {
		if value, ok := node.(*dst.BasicLit); ok && value.Kind == token.STRING && value.Value == strconv.Quote(upstreamAddress) {
			value.Value = strconv.Quote(address)
			changed++
		}
		return true
	})
	if changed != 1 {
		return fmt.Errorf("expected one provider address, found %d", changed)
	}
	return nil
}

// checkImagesBeforeChange inserts the image check before Apply claims ownership.
// Up to there upstream has only staged and validated the files.
func checkImagesBeforeChange(file *dst.File) error {
	fn, err := findMethod(file, "Engine", "Apply")
	if err != nil {
		return err
	}
	index := -1
	for i, stmt := range fn.Body.List {
		assign, ok := stmt.(*dst.AssignStmt)
		if !ok || len(assign.Lhs) != 1 || !isSelector(assign.Lhs[0], "result", "Claimed") {
			continue
		}
		if index != -1 {
			return fmt.Errorf("ownership claimed more than once in Apply")
		}
		index = i
	}
	if index < 0 {
		return fmt.Errorf("ownership claim missing in Apply")
	}
	check := &dst.IfStmt{
		Init: &dst.AssignStmt{
			Lhs: []dst.Expr{dst.NewIdent("err")},
			Tok: token.DEFINE,
			Rhs: []dst.Expr{engineCall("checkImages", dst.NewIdent("ctx"), dst.NewIdent("stage"), dst.NewIdent("payload"))},
		},
		Cond: &dst.BinaryExpr{X: dst.NewIdent("err"), Op: token.NEQ, Y: dst.NewIdent("nil")},
		Body: &dst.BlockStmt{List: []dst.Stmt{
			&dst.ReturnStmt{Results: []dst.Expr{dst.NewIdent("result"), dst.NewIdent("err")}},
		}},
	}
	check.Decs.After = dst.EmptyLine
	fn.Body.List = append(fn.Body.List[:index], append([]dst.Stmt{check}, fn.Body.List[index:]...)...)
	return nil
}

// explainFailedStart wraps both activation calls in applyUnits.
func explainFailedStart(file *dst.File) error {
	fn, err := findMethod(file, "Engine", "applyUnits")
	if err != nil {
		return err
	}
	calls := map[string]int{"Restart": 0, "TryRestart": 0}
	wrap := func(expr dst.Expr) dst.Expr {
		call, ok := expr.(*dst.CallExpr)
		if !ok || len(call.Args) != 2 {
			return expr
		}
		method, ok := call.Fun.(*dst.SelectorExpr)
		if !ok || !isSelector(method.X, "e", "Units") {
			return expr
		}
		if _, targeted := calls[method.Sel.Name]; !targeted {
			return expr
		}
		calls[method.Sel.Name]++
		return engineCall("explain", dst.NewIdent("ctx"), dst.Clone(call.Args[1]).(dst.Expr), call)
	}
	dst.Inspect(fn.Body, func(node dst.Node) bool {
		switch stmt := node.(type) {
		case *dst.AssignStmt:
			for i := range stmt.Rhs {
				stmt.Rhs[i] = wrap(stmt.Rhs[i])
			}
		case *dst.ReturnStmt:
			for i := range stmt.Results {
				stmt.Results[i] = wrap(stmt.Results[i])
			}
		}
		return true
	})
	for name, count := range calls {
		if count != 1 {
			return fmt.Errorf("expected one %s call in applyUnits, found %d", name, count)
		}
	}
	return nil
}

// acceptOurCommands lets the fake host of the upstream tests run the commands of the overlay.
func acceptOurCommands(file *dst.File) error {
	fn, err := findMethod(file, "fakeHost", "Run")
	if err != nil {
		return err
	}
	changed := 0
	dst.Inspect(fn.Body, func(node dst.Node) bool {
		clause, ok := node.(*dst.CaseClause)
		if !ok || len(clause.List) != 1 {
			return true
		}
		if value, ok := clause.List[0].(*dst.BasicLit); ok && value.Value == `"sync"` {
			clause.List = append(clause.List, dst.NewIdent("platformAgent"),
				&dst.BasicLit{Kind: token.STRING, Value: `"systemctl"`}, &dst.BasicLit{Kind: token.STRING, Value: `"journalctl"`})
			changed++
		}
		return true
	})
	if changed != 1 {
		return fmt.Errorf("expected one sync command in fakeHost.Run, found %d", changed)
	}
	return nil
}

func engineCall(name string, args ...dst.Expr) *dst.CallExpr {
	return &dst.CallExpr{Fun: &dst.SelectorExpr{X: dst.NewIdent("e"), Sel: dst.NewIdent(name)}, Args: args}
}

func findMethod(file *dst.File, receiver, name string) (*dst.FuncDecl, error) {
	for _, decl := range file.Decls {
		fn, ok := decl.(*dst.FuncDecl)
		if !ok || fn.Name.Name != name || fn.Recv == nil || len(fn.Recv.List) != 1 || fn.Body == nil {
			continue
		}
		owner := fn.Recv.List[0].Type
		if pointer, ok := owner.(*dst.StarExpr); ok {
			owner = pointer.X
		}
		if isIdentifier(owner, receiver) {
			return fn, nil
		}
	}
	return nil, fmt.Errorf("missing %s.%s", receiver, name)
}

func isSelector(expr dst.Expr, receiver, name string) bool {
	selector, ok := expr.(*dst.SelectorExpr)
	return ok && isIdentifier(selector.X, receiver) && selector.Sel.Name == name
}

func isIdentifier(expr dst.Expr, name string) bool {
	identifier, ok := expr.(*dst.Ident)
	return ok && identifier.Name == name
}
