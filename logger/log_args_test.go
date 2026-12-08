// SPDX-FileCopyrightText: 2026 TOSSI Foundation
// SPDX-License-Identifier: Apache-2.0

package logger

import (
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// sensitiveArg names values that must never reach a log: subscriber identifiers and
// authentication material (RES*, XRES*, RAND, AUTN, AUTS, Kausf, Kseaf, vectors, raw bodies).
var sensitiveArg = regexp.MustCompile(`(?i)supi|suci|ueid|authctxid|confirmationdataresponseid|eapsessionid|` +
	`resstar|xres|\brand\b|\.rand\b|autn|auts|kausf|kseaf|vector|av5g|avEapAkaPrime|` +
	`updateconfirmationdata|updateauthenticationinfo|authinforeq\b|authinforesult\b|updateeapsession|eappayload|gpsi|msisdn`)

var logCall = regexp.MustCompile(`^(Debug|Info|Warn|Error|Fatal|Panic)`)

// boundedArg are fields of a sensitive object that are bounded enumerations (the auth type).
var boundedArg = regexp.MustCompile(`\.AuthType\.$`)

// TestNoSensitiveLogArguments parses every non-test Go file of the AUSF: no log call may take an
// argument that names a subscriber identifier or authentication material, unless it goes
// through Redact or SafeErr.
func TestNoSensitiveLogArguments(t *testing.T) {
	fset := token.NewFileSet()
	err := filepath.WalkDir("..", func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
			return err
		}
		f, perr := parser.ParseFile(fset, path, nil, 0)
		if perr != nil {
			return perr
		}
		ast.Inspect(f, func(n ast.Node) bool {
			call, ok := n.(*ast.CallExpr)
			if !ok {
				return true
			}
			sel, ok := call.Fun.(*ast.SelectorExpr)
			if !ok || !logCall.MatchString(sel.Sel.Name) {
				return true
			}
			recv, ok := sel.X.(*ast.SelectorExpr)
			if !ok || !strings.HasSuffix(recv.Sel.Name, "Log") {
				return true
			}
			for _, a := range call.Args {
				if _, lit := a.(*ast.BasicLit); lit {
					continue
				}
				src := exprText(fset, a)
				if strings.Contains(src, "SafeErr(") || strings.Contains(src, "Redact(") {
					continue
				}
				if sensitiveArg.MatchString(src) && !boundedArg.MatchString(src) {
					t.Errorf("%s: log argument %q names sensitive data", fset.Position(a.Pos()), src)
				}
			}
			return true
		})
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

func exprText(fset *token.FileSet, e ast.Expr) string {
	var b strings.Builder
	ast.Inspect(e, func(n ast.Node) bool {
		switch x := n.(type) {
		case *ast.Ident:
			b.WriteString(x.Name + ".")
		case *ast.CallExpr:
			if s, ok := x.Fun.(*ast.SelectorExpr); ok {
				b.WriteString(s.Sel.Name + "(")
			}
		}
		return true
	})
	_ = fset
	return b.String()
}
