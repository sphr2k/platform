package main

import (
	"bytes"
	"embed"
	"fmt"
	"go/token"
	"os"
	"path/filepath"
	"strings"

	"github.com/dave/dst"
	"github.com/dave/dst/decorator"
)

const (
	portalPackage = "internal/services/zero_trust_access_ai_controls_mcp_portal"
	tokenPackage  = "internal/services/zero_trust_access_service_token"
)

//go:embed extensions/*.go.tmpl
var extensions embed.FS

func transform(root string) error {
	edits := []struct {
		path string
		edit func(*dst.File) error
	}{
		{portalPackage + "/model.go", enablePortalRefresh},
		{portalPackage + "/resource.go", decodePortalState},
		{tokenPackage + "/resource.go", initializeTokenVersion},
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

	for _, name := range []string{"readback.go", "readback_test.go"} {
		path := filepath.Join(root, portalPackage, "gateway_portal_"+name)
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

func enablePortalRefresh(file *dst.File) error {
	models := map[string]bool{
		"ZeroTrustAccessAIControlsMcpPortalServersUpdatedPromptsModel": false,
		"ZeroTrustAccessAIControlsMcpPortalServersUpdatedToolsModel":   false,
	}
	for _, decl := range file.Decls {
		group, ok := decl.(*dst.GenDecl)
		if !ok || group.Tok != token.TYPE {
			continue
		}
		for _, spec := range group.Specs {
			model := spec.(*dst.TypeSpec)
			seen, targeted := models[model.Name.Name]
			if !targeted {
				continue
			}
			fields, ok := model.Type.(*dst.StructType)
			if !ok || seen {
				return fmt.Errorf("expected a single struct for %s", model.Name.Name)
			}
			models[model.Name.Name] = true
			changed := 0
			for _, field := range fields.Fields.List {
				if len(field.Names) != 1 {
					continue
				}
				name := field.Names[0].Name
				if name != "Alias" && name != "Description" {
					continue
				}
				key := strings.ToLower(name)
				expected := "`tfsdk:\"" + key + "\" json:\"" + key + ",optional,no_refresh\"`"
				if field.Tag == nil || field.Tag.Value != expected {
					return fmt.Errorf("unexpected refresh tag for %s.%s", model.Name.Name, name)
				}
				field.Tag.Value = strings.Replace(expected, ",no_refresh", "", 1)
				changed++
			}
			if changed != 2 {
				return fmt.Errorf("expected two refresh fields in %s, found %d", model.Name.Name, changed)
			}
		}
	}
	for name, seen := range models {
		if !seen {
			return fmt.Errorf("missing portal model %s", name)
		}
	}
	return nil
}

func decodePortalState(file *dst.File) error {
	for _, name := range []string{"Read", "ImportState"} {
		fn, err := findMethod(file, "ZeroTrustAccessAIControlsMcpPortalResource", name)
		if err != nil {
			return err
		}
		var matches []*dst.CallExpr
		dst.Inspect(fn.Body, func(node dst.Node) bool {
			call, ok := node.(*dst.CallExpr)
			if ok && isSelector(call.Fun, "apijson", "Unmarshal") {
				matches = append(matches, call)
			}
			return true
		})
		if len(matches) != 1 {
			return fmt.Errorf("expected one response decoder in %s, found %d", name, len(matches))
		}
		matches[0].Fun = dst.NewIdent("unmarshalPortalState")
	}
	return nil
}

func initializeTokenVersion(file *dst.File) error {
	fn, err := findMethod(file, "ZeroTrustAccessServiceTokenResource", "ImportState")
	if err != nil {
		return err
	}
	index := -1
	for i, stmt := range fn.Body.List {
		assign, ok := stmt.(*dst.AssignStmt)
		if !ok || assign.Tok != token.ASSIGN || len(assign.Lhs) != 1 || len(assign.Rhs) != 1 {
			continue
		}
		if isSelector(assign.Lhs[0], "data", "ClientSecretVersion") {
			return fmt.Errorf("service token import already sets a rotation counter")
		}
		if isSelector(assign.Lhs[0], "data", "ID") {
			if index != -1 {
				return fmt.Errorf("multiple token IDs assigned in ImportState")
			}
			index = i
		}
	}
	if index < 0 {
		return fmt.Errorf("token ID assignment missing in ImportState")
	}
	version := &dst.AssignStmt{
		Lhs: []dst.Expr{&dst.SelectorExpr{X: dst.NewIdent("data"), Sel: dst.NewIdent("ClientSecretVersion")}},
		Tok: token.ASSIGN,
		Rhs: []dst.Expr{&dst.CallExpr{
			Fun:  &dst.SelectorExpr{X: dst.NewIdent("types"), Sel: dst.NewIdent("Float64Value")},
			Args: []dst.Expr{&dst.BasicLit{Kind: token.INT, Value: "1"}},
		}},
	}
	version.Decs.Before = dst.NewLine
	version.Decs.Start.Append("// Import starts at the same local rotation counter as creation.")
	fn.Body.List = append(fn.Body.List[:index+1], append([]dst.Stmt{version}, fn.Body.List[index+1:]...)...)
	return nil
}

func findMethod(file *dst.File, receiver, name string) (*dst.FuncDecl, error) {
	for _, decl := range file.Decls {
		fn, ok := decl.(*dst.FuncDecl)
		if !ok || fn.Name.Name != name || fn.Recv == nil || len(fn.Recv.List) != 1 {
			continue
		}
		pointer, ok := fn.Recv.List[0].Type.(*dst.StarExpr)
		if ok && isIdentifier(pointer.X, receiver) && fn.Body != nil {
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
