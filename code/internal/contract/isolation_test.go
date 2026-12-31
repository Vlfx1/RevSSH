package contract_test

import (
	"bytes"
	"encoding/json"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"testing"
)

// Closed minimal contract whitelist (spec v0.2.0 §三 T0).
var (
	allowedContractConsts = map[string]bool{
		"ExitOK": true, "ExitError": true, "ExitUsage": true,
		"Ed25519KeyType": true, "Ed25519PublicKeySize": true, "Ed25519WireSize": true,
		"TunnelUserName": true, "TunnelListenPort": true,
	}
	allowedContractTypes = map[string]bool{
		"Ed25519PublicKey": true,
	}
	allowedContractFuncs = map[string]bool{
		"ParseEd25519PublicKey": true,
		"SHA256Fingerprint":     true,
		"IsValidSlot":           true,
		"IsValidSlotAddr":       true,
	}
)

// checkContractASTFile checks one non-test AST file of package contract.
// It enforces: only whitelisted top-level const/type/func declarations, zero
// init(), zero methods/receivers, zero global var declarations (including blank
// identifiers and multi-name blocks), and zero non-stdlib imports.
func checkContractASTFile(f *ast.File) []string {
	var violations []string
	for _, imp := range f.Imports {
		path := strings.Trim(imp.Path.Value, `"`)
		if strings.HasPrefix(path, "revssh/") || strings.Contains(path, ".") {
			violations = append(violations, "non-stdlib import forbidden in shared contract: "+path)
		}
	}
	for _, decl := range f.Decls {
		switch d := decl.(type) {
		case *ast.GenDecl:
			switch d.Tok {
			case token.IMPORT:
				// Imports are checked via f.Imports above (stdlib only).
			case token.VAR:
				var names []string
				for _, sp := range d.Specs {
					if vs, ok := sp.(*ast.ValueSpec); ok {
						for _, n := range vs.Names {
							names = append(names, n.Name)
						}
					}
				}
				violations = append(violations, "global var forbidden in shared contract: "+strings.Join(names, ","))
			case token.CONST:
				for _, sp := range d.Specs {
					vs, ok := sp.(*ast.ValueSpec)
					if !ok {
						violations = append(violations, "unexpected const spec")
						continue
					}
					for _, n := range vs.Names {
						if !allowedContractConsts[n.Name] {
							violations = append(violations, "const "+n.Name+" not in whitelist")
						}
					}
				}
			case token.TYPE:
				for _, sp := range d.Specs {
					ts, ok := sp.(*ast.TypeSpec)
					if !ok {
						violations = append(violations, "unexpected type spec")
						continue
					}
					if !allowedContractTypes[ts.Name.Name] {
						violations = append(violations, "type "+ts.Name.Name+" not in whitelist")
					}
				}
			default:
				violations = append(violations, "forbidden declaration token: "+d.Tok.String())
			}
		case *ast.FuncDecl:
			name := d.Name.Name
			if d.Recv != nil {
				violations = append(violations, "method with receiver forbidden: "+name)
				continue
			}
			if name == "init" {
				violations = append(violations, "init() function forbidden in shared contract")
				continue
			}
			if !allowedContractFuncs[name] {
				violations = append(violations, "func "+name+" not in whitelist")
			}
		default:
			violations = append(violations, "unknown top-level declaration type")
		}
	}
	return violations
}

func containsViolation(violations []string, substr string) bool {
	for _, v := range violations {
		if strings.Contains(v, substr) {
			return true
		}
	}
	return false
}

func contractSourceFiles(t *testing.T) ([]string, string) {
	t.Helper()
	wd, err := os.Getwd()
	if err != nil {
		t.Fatalf("getwd: %v", err)
	}
	entries, err := os.ReadDir(wd)
	if err != nil {
		t.Fatalf("readdir contract: %v", err)
	}
	var files []string
	for _, de := range entries {
		name := de.Name()
		if de.IsDir() || !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
			continue
		}
		files = append(files, filepath.Join(wd, name))
	}
	sort.Strings(files)
	if len(files) == 0 {
		t.Fatal("no non-test .go source files found in contract (fail-closed)")
	}
	return files, wd
}

func TestContractASTWhitelist(t *testing.T) {
	files, _ := contractSourceFiles(t)
	fset := token.NewFileSet()
	var allNames []string
	var allConsts, allTypes, allFuncs []string

	for _, path := range files {
		f, err := parser.ParseFile(fset, path, nil, 0)
		if err != nil {
			t.Fatalf("parse %s: %v", path, err)
		}
		viol := checkContractASTFile(f)
		if len(viol) > 0 {
			t.Fatalf("AST whitelist violations in %s: %v", filepath.Base(path), viol)
		}
		for _, decl := range f.Decls {
			switch d := decl.(type) {
			case *ast.GenDecl:
				for _, sp := range d.Specs {
					switch s := sp.(type) {
					case *ast.ValueSpec:
						for _, n := range s.Names {
							allNames = append(allNames, n.Name)
							allConsts = append(allConsts, n.Name)
						}
					case *ast.TypeSpec:
						allNames = append(allNames, s.Name.Name)
						allTypes = append(allTypes, s.Name.Name)
					}
				}
			case *ast.FuncDecl:
				allNames = append(allNames, d.Name.Name)
				allFuncs = append(allFuncs, d.Name.Name)
			}
		}
	}

	// Completeness: all 13 required whitelist declarations must actually exist
	// and there must be zero duplicates or extra declarations. This prevents a
	// vacuous pass if someone deletes required contract symbols.
	expectedConsts := []string{
		"Ed25519KeyType", "Ed25519PublicKeySize", "Ed25519WireSize",
		"ExitError", "ExitOK", "ExitUsage", "TunnelListenPort", "TunnelUserName",
	}
	expectedTypes := []string{"Ed25519PublicKey"}
	expectedFuncs := []string{"IsValidSlot", "IsValidSlotAddr", "ParseEd25519PublicKey", "SHA256Fingerprint"}
	sort.Strings(allNames)
	sort.Strings(allConsts)
	sort.Strings(allTypes)
	sort.Strings(allFuncs)
	if !equalStrings(allConsts, expectedConsts) {
		t.Fatalf("contract const set mismatch: got %v, want %v", allConsts, expectedConsts)
	}
	if !equalStrings(allTypes, expectedTypes) {
		t.Fatalf("contract type set mismatch: got %v, want %v", allTypes, expectedTypes)
	}
	if !equalStrings(allFuncs, expectedFuncs) {
		t.Fatalf("contract func set mismatch: got %v, want %v", allFuncs, expectedFuncs)
	}
	if len(allNames) != 13 {
		t.Fatalf("total top-level declarations = %d (%v), want exactly 13", len(allNames), allNames)
	}
}

func equalStrings(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

func TestContractASTInjectionRedAnchors(t *testing.T) {
	files, _ := contractSourceFiles(t)
	var cleanPath string
	for _, p := range files {
		if filepath.Base(p) == "wire.go" {
			cleanPath = p
		}
	}
	if cleanPath == "" {
		t.Fatal("wire.go not found for baseline AST injection red anchor")
	}
	fset := token.NewFileSet()
	base, err := parser.ParseFile(fset, cleanPath, nil, 0)
	if err != nil {
		t.Fatalf("parse clean baseline: %v", err)
	}
	// Positive control: unmodified baseline must be green (guards against a
	// broken checker that always reports violations).
	if v := checkContractASTFile(base); len(v) != 0 {
		t.Fatalf("clean baseline unexpectedly reported violations (checker broken): %v", v)
	}

	cases := []struct {
		name     string
		snippet  string
		wantSub  string
		toImport bool
	}{
		{"inject type Registry", "type Registry struct{}", "type Registry not in whitelist", false},
		{"inject type Config", "type Config struct{}", "type Config not in whitelist", false},
		{"inject type Device", "type Device struct{}", "type Device not in whitelist", false},
		{"inject type PendingEntry", "type PendingEntry struct{}", "type PendingEntry not in whitelist", false},
		{"inject type BlacklistEntry", "type BlacklistEntry struct{}", "type BlacklistEntry not in whitelist", false},
		{"inject cloud path const", `const DefaultConfigPath = "/etc/revssh/config.json"`, "const DefaultConfigPath not in whitelist", false},
		{"inject unexported const", "const internalHelper = 1", "const internalHelper not in whitelist", false},
		{"inject global var", "var slotCache = map[string]string{}", "global var forbidden", false},
		{"inject multi-name var block", "var (\n\tx, y = 1, 2\n)", "global var forbidden", false},
		{"inject blank var", "var _ = 1", "global var forbidden", false},
		{"inject init", "func init() {}", "init() function forbidden", false},
		{"inject unexported func", "func readSSHString() {}", "func readSSHString not in whitelist", false},
		{"inject server-only func", "func ParseEnrollCommand() {}", "func ParseEnrollCommand not in whitelist", false},
		{"inject method on whitelisted type", "func (k Ed25519PublicKey) Extra() {}", "method with receiver forbidden", false},
		{"inject server import", `import _ "revssh/internal/gate"`, "non-stdlib import forbidden", true},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			sf, err := parser.ParseFile(fset, "injected.go", "package contract\n"+tc.snippet+"\n", 0)
			if err != nil {
				t.Fatalf("injection snippet failed to parse (test bug): %v", err)
			}
			// Build a mutated copy of the real parsed *ast.File by injecting AST nodes.
			mutated := *base
			mutated.Decls = append([]ast.Decl(nil), base.Decls...)
			if tc.toImport {
				mutated.Imports = append([]*ast.ImportSpec(nil), base.Imports...)
			}
			if tc.toImport {
				for _, imp := range sf.Imports {
					mutated.Imports = append(mutated.Imports, imp)
					mutated.Decls = append(mutated.Decls, &ast.GenDecl{
						Tok:   token.IMPORT,
						Specs: []ast.Spec{imp},
					})
				}
			} else {
				mutated.Decls = append(mutated.Decls, sf.Decls...)
			}
			viol := checkContractASTFile(&mutated)
			if len(viol) == 0 {
				t.Fatalf("red anchor failed: AST injection %q produced ZERO violations", tc.snippet)
			}
			if !containsViolation(viol, tc.wantSub) {
				t.Fatalf("red anchor failed with WRONG reason: got %v, want substring %q", viol, tc.wantSub)
			}
		})
	}
}

func findModuleRoot(t *testing.T) string {
	t.Helper()
	wd, err := os.Getwd()
	if err != nil {
		t.Fatalf("getwd: %v", err)
	}
	dir := wd
	for i := 0; i < 10; i++ {
		gm := filepath.Join(dir, "go.mod")
		if raw, err := os.ReadFile(gm); err == nil {
			first := strings.TrimSpace(strings.SplitN(string(raw), "\n", 2)[0])
			if first == "module revssh" {
				return dir
			}
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			break
		}
		dir = parent
	}
	t.Fatalf("could not locate code/go.mod with module revssh above %s", wd)
	return ""
}

func cleanGoEnv(goos, goarch string) []string {
	var env []string
	for _, kv := range os.Environ() {
		k := strings.SplitN(kv, "=", 2)[0]
		switch strings.ToUpper(k) {
		case "GOFLAGS", "CGO_ENABLED", "GOOS", "GOARCH", "GOEXPERIMENT":
			continue
		}
		env = append(env, kv)
	}
	return append(env,
		"CGO_ENABLED=0",
		"GOOS="+goos,
		"GOARCH="+goarch,
	)
}

// listNonStdDeps runs go list -deps and returns non-stdlib package import paths.
// Fail-closed: non-zero exit OR empty package list returns an error.
func listNonStdDeps(t *testing.T, goos, goarch, pkg string, extraArgs ...string) ([]string, error) {
	t.Helper()
	goBin, err := exec.LookPath("go")
	if err != nil {
		t.Fatalf("go executable not found on PATH: %v", err)
	}
	root := findModuleRoot(t)
	touchModuleFilesForTestlog(t, root)
	args := []string{"list"}
	args = append(args, extraArgs...)
	args = append(args, "-deps", "-f={{if not .Standard}}{{.ImportPath}}{{end}}", pkg)

	cmd := exec.Command(goBin, args...)
	cmd.Dir = root
	cmd.Env = cleanGoEnv(goos, goarch)
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		return nil, errGoList{err: err, stderr: stderr.String()}
	}
	var pkgs []string
	for _, line := range strings.Split(stdout.String(), "\n") {
		s := strings.TrimSpace(line)
		if s != "" {
			pkgs = append(pkgs, s)
		}
	}
	if len(pkgs) == 0 {
		return nil, errGoListEmpty{}
	}
	return pkgs, nil
}

// touchModuleFilesForTestlog reads module *.go and go.mod in-process via
// os.ReadFile so Go's testing testlog records them. Without this, external
// `go list` subprocess reads are invisible to Go's test cache and plain
// `go test ./...` (without -count=1) could return stale cached pass results
// after dependency-affecting source edits.
func touchModuleFilesForTestlog(t *testing.T, root string) {
	t.Helper()
	err := filepath.WalkDir(root, func(path string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			if path != root && strings.HasPrefix(d.Name(), ".") {
				return filepath.SkipDir
			}
			return nil
		}
		name := d.Name()
		if strings.HasSuffix(name, ".go") || name == "go.mod" {
			if _, err := os.ReadFile(path); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		t.Fatalf("testlog module source read failed (fail-closed): %v", err)
	}
}

type errGoList struct {
	err    error
	stderr string
}

func (e errGoList) Error() string {
	return "go list failed: " + e.err.Error() + ": " + strings.TrimSpace(e.stderr)
}

type errGoListEmpty struct{}

func (errGoListEmpty) Error() string {
	return "go list returned empty non-std package list (fail-closed)"
}

func clientDepAllowed(p string) bool {
	if p == "revssh/cmd/revssh-client" || p == "revssh/internal/contract" {
		return true
	}
	return p == "revssh/internal/client" || strings.HasPrefix(p, "revssh/internal/client/")
}

func serverDepAllowed(p string) bool {
	for _, exact := range []string{
		"revssh/cmd/revssh", "revssh/internal/contract", "revssh/internal/server",
		"revssh/internal/registry", "revssh/internal/gate", "revssh/internal/sshconfig",
	} {
		if p == exact {
			return true
		}
	}
	for _, prefix := range []string{
		"revssh/internal/server/", "revssh/internal/registry/",
		"revssh/internal/gate/", "revssh/internal/sshconfig/",
	} {
		if strings.HasPrefix(p, prefix) {
			return true
		}
	}
	return false
}

// checkDepWhitelist validates non-std package list against allowlist. It fails
// closed on empty list, non-module-prefixed garbage lines (bad -f template or
// corrupted stdout), or any package outside allowlist.
func checkDepWhitelist(pkgs []string, allowed func(string) bool) error {
	if len(pkgs) == 0 {
		return errGoListEmpty{}
	}
	var bad []string
	for _, p := range pkgs {
		if !strings.HasPrefix(p, "revssh/") || !allowed(p) {
			bad = append(bad, p)
		}
	}
	if len(bad) > 0 {
		sort.Strings(bad)
		return &errDepForbidden{pkgs: bad}
	}
	return nil
}

type errDepForbidden struct{ pkgs []string }

func (e *errDepForbidden) Error() string {
	return "forbidden non-std dependency package(s): " + strings.Join(e.pkgs, ", ")
}

func containsStr(list []string, want string) bool {
	for _, s := range list {
		if s == want {
			return true
		}
	}
	return false
}

func TestClientDependencyWhitelistThreePlatforms(t *testing.T) {
	targets := []struct{ goos, goarch string }{
		{"windows", "amd64"},
		{"linux", "amd64"},
		{"linux", "arm64"},
	}
	for _, tg := range targets {
		name := tg.goos + "/" + tg.goarch
		t.Run(name, func(t *testing.T) {
			pkgs, err := listNonStdDeps(t, tg.goos, tg.goarch, "./cmd/revssh-client")
			if err != nil {
				t.Fatalf("go list failed (fail-closed): %v", err)
			}
			if err := checkDepWhitelist(pkgs, clientDepAllowed); err != nil {
				t.Fatalf("client dependency whitelist failed: %v (got %v)", err, pkgs)
			}
			for _, mustHave := range []string{"revssh/cmd/revssh-client", "revssh/internal/client", "revssh/internal/contract"} {
				if !containsStr(pkgs, mustHave) {
					t.Fatalf("expected package %q missing from go list output %v", mustHave, pkgs)
				}
			}
		})
	}
}

func TestServerDependencyWhitelistLinux(t *testing.T) {
	pkgs, err := listNonStdDeps(t, "linux", "amd64", "./cmd/revssh")
	if err != nil {
		t.Fatalf("server go list failed (fail-closed): %v", err)
	}
	if err := checkDepWhitelist(pkgs, serverDepAllowed); err != nil {
		t.Fatalf("server dependency whitelist failed: %v (got %v)", err, pkgs)
	}
	if containsStr(pkgs, "revssh/internal/client") {
		t.Fatalf("server binary depends on internal/client: %v", pkgs)
	}
	for _, mustHave := range []string{"revssh/cmd/revssh", "revssh/internal/server", "revssh/internal/gate", "revssh/internal/registry"} {
		if !containsStr(pkgs, mustHave) {
			t.Fatalf("expected server package %q missing from go list output %v", mustHave, pkgs)
		}
	}
}

func TestDependencyOverlayGateRedAnchor(t *testing.T) {
	root := findModuleRoot(t)
	clientGo := filepath.Join(root, "internal", "client", "client.go")
	srcBytes, err := os.ReadFile(clientGo)
	if err != nil {
		t.Fatalf("read client.go: %v", err)
	}
	src := string(srcBytes)
	needle := `"revssh/internal/contract"`
	if !strings.Contains(src, needle) {
		t.Fatal("client.go does not contain expected contract import anchor (test fixture stale)")
	}

	// Side-by-side positive control on the exact same platform without overlay.
	cleanPkgs, err := listNonStdDeps(t, "windows", "amd64", "./cmd/revssh-client")
	if err != nil || checkDepWhitelist(cleanPkgs, clientDepAllowed) != nil {
		t.Fatalf("clean client deps must be green before overlay red anchor: pkgs=%v err=%v", cleanPkgs, err)
	}

	tmp := t.TempDir()
	backing := filepath.Join(tmp, "client_injected.go")
	injectedSrc := strings.Replace(src, needle, needle+"\n\t_ \"revssh/internal/gate\"", 1)
	if injectedSrc == src {
		t.Fatal("injection replacement did not change client source (test bug)")
	}
	if err := os.WriteFile(backing, []byte(injectedSrc), 0o600); err != nil {
		t.Fatalf("write backing file: %v", err)
	}
	overlayJSON := map[string]any{
		"Replace": map[string]string{
			clientGo: backing,
		},
	}
	rawOverlay, err := json.Marshal(overlayJSON)
	if err != nil {
		t.Fatalf("marshal overlay json: %v", err)
	}
	overlayPath := filepath.Join(tmp, "overlay.json")
	if err := os.WriteFile(overlayPath, rawOverlay, 0o600); err != nil {
		t.Fatalf("write overlay json: %v", err)
	}

	pkgs, err := listNonStdDeps(t, "windows", "amd64", "./cmd/revssh-client", "-overlay="+overlayPath)
	if err != nil {
		// Red anchor must produce a VALID dependency graph that our whitelist
		// gate rejects — NOT a go list compilation failure.
		t.Fatalf("-overlay injection caused go list failure instead of whitelist violation: %v", err)
	}
	if !containsStr(pkgs, "revssh/internal/gate") {
		t.Fatalf("-overlay did not pull internal/gate into dependency graph (overlay ineffective): %v", pkgs)
	}
	werr := checkDepWhitelist(pkgs, clientDepAllowed)
	if werr == nil {
		t.Fatal("red anchor FAILED: client dependency gate accepted injected internal/gate import")
	}
	if !strings.Contains(werr.Error(), "revssh/internal/gate") {
		t.Fatalf("red anchor reported wrong package: got %q, want mentioning revssh/internal/gate", werr.Error())
	}
}

func TestDependencyGateFailClosedRedAnchors(t *testing.T) {
	// 1) Empty output list must fail closed in whitelist checker.
	if err := checkDepWhitelist(nil, clientDepAllowed); err == nil {
		t.Fatal("fail-closed red anchor failed: nil package list accepted")
	}
	if err := checkDepWhitelist([]string{}, clientDepAllowed); err == nil {
		t.Fatal("fail-closed red anchor failed: empty package list accepted")
	}
	// 2) Malformed/garbage template output line must fail closed.
	if err := checkDepWhitelist([]string{"true"}, clientDepAllowed); err == nil {
		t.Fatal("fail-closed red anchor failed: non-import-path garbage line accepted")
	}
	// 3) Non-zero go list exit must propagate as error (not swallowed as 0 matches).
	if _, err := listNonStdDeps(t, "linux", "amd64", "./cmd/nonexistent-redanchor-t0"); err == nil {
		t.Fatal("fail-closed red anchor failed: go list on nonexistent package returned nil error")
	}
	// 4) Broken overlay backing Go syntax must not yield a green whitelist pass.
	root := findModuleRoot(t)
	clientGo := filepath.Join(root, "internal", "client", "client.go")
	tmp := t.TempDir()
	backing := filepath.Join(tmp, "broken_client.go")
	if err := os.WriteFile(backing, []byte("package client\nimport _ \"revssh/internal/nonexistent-redanchor-pkg\"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	overlayPath := filepath.Join(tmp, "broken_overlay.json")
	raw, _ := json.Marshal(map[string]any{"Replace": map[string]string{clientGo: backing}})
	if err := os.WriteFile(overlayPath, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	pkgs, err := listNonStdDeps(t, "windows", "amd64", "./cmd/revssh-client", "-overlay="+overlayPath)
	if err == nil {
		// If go list tolerated it (some modes return exit 0 with partial list),
		// whitelist must still reject the injected nonexistent package.
		if werr := checkDepWhitelist(pkgs, clientDepAllowed); werr == nil {
			t.Fatalf("broken overlay neither failed go list nor tripped whitelist: pkgs=%v", pkgs)
		}
	}
}
