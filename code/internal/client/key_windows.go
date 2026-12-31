//go:build windows

package client

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"sort"
	"strings"
	"syscall"
	"time"
	"unsafe"
)

const (
	windowsTokenQuery = 0x0008
	windowsTokenUser  = 1

	windowsSEFileObject          = 1
	windowsOWNERSecurityInfo     = 0x00000001
	windowsDACLSecurityInfo      = 0x00000004
	windowsSEDACLPresent         = 0x0004
	windowsSEDACLProtected       = 0x1000
	windowsACLSizeInformationCls = 2
	windowsAccessAllowedACEType  = 0
	windowsAccessDeniedACEType   = 1
	windowsFileAllAccess         = 0x001F01FF
	windowsFileWriteMask         = 0x0002 | 0x0004 | 0x0010 | 0x0040 | 0x0100 | 0x10000 | 0x40000 | 0x80000 | 0x10000000 | 0x40000000
	windowsFileAttrReparsePoint  = 0x00000400
	windowsInvalidFileAttributes = 0xFFFFFFFF
	windowsInheritedACEFlag      = 0x10
	windowsObjectInheritFlags    = 0x03
)

var (
	aclAdvapi32 = syscall.NewLazyDLL("advapi32.dll")
	aclKernel32 = syscall.NewLazyDLL("kernel32.dll")

	procACLOpenProcessToken           = aclAdvapi32.NewProc("OpenProcessToken")
	procACLGetTokenInformation        = aclAdvapi32.NewProc("GetTokenInformation")
	procACLConvertSidToStringSidW     = aclAdvapi32.NewProc("ConvertSidToStringSidW")
	procACLGetNamedSecurityInfoW      = aclAdvapi32.NewProc("GetNamedSecurityInfoW")
	procACLGetSecurityDescriptorOwner = aclAdvapi32.NewProc("GetSecurityDescriptorOwner")
	procACLGetSDControl               = aclAdvapi32.NewProc("GetSecurityDescriptorControl")
	procACLGetAclInformation          = aclAdvapi32.NewProc("GetAclInformation")
	procACLGetAce                     = aclAdvapi32.NewProc("GetAce")
	procACLGetCurrentProcess          = aclKernel32.NewProc("GetCurrentProcess")
	procACLLocalFree                  = aclKernel32.NewProc("LocalFree")
	procACLGetFileAttributesW         = aclKernel32.NewProc("GetFileAttributesW")
)

type aclSIDAndAttributes struct {
	Sid        unsafe.Pointer
	Attributes uint32
}

type aclTokenUser struct {
	User aclSIDAndAttributes
}

type aclACEHeader struct {
	AceType  byte
	AceFlags byte
	AceSize  uint16
}

type aclSizeInformation struct {
	AceCount      uint32
	AclBytesInUse uint32
	AclBytesFree  uint32
}

type aclDACLEntry struct {
	Sid      string
	Mask     uint32
	AceType  byte
	AceFlags byte
}

func findICACLS() (string, error) {
	candidate := windowsSystem32Path("icacls.exe")
	if st, err := os.Lstat(candidate); err == nil && st.Mode().IsRegular() && st.Mode()&os.ModeSymlink == 0 {
		if err := rejectReparsePath(candidate); err != nil {
			return "", err
		}
		return candidate, nil
	}
	return "", fmt.Errorf("icacls not found at trusted path %s", candidate)
}

func currentWindowsPrincipal() (string, error) {
	if u, err := user.Current(); err == nil && u.Username != "" {
		if strings.Contains(u.Username, `\`) {
			return u.Username, nil
		}
		if dom := os.Getenv("USERDOMAIN"); dom != "" {
			return dom + `\` + u.Username, nil
		}
		return u.Username, nil
	}
	name := os.Getenv("USERNAME")
	if name == "" {
		return "", fmt.Errorf("cannot determine current Windows user")
	}
	if dom := os.Getenv("USERDOMAIN"); dom != "" {
		return dom + `\` + name, nil
	}
	return name, nil
}

func runICACLS(ctx context.Context, args ...string) (string, error) {
	icacls, err := findICACLS()
	if err != nil {
		return "", err
	}
	cctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	cmd := exec.CommandContext(cctx, icacls, args...)
	cmd.Stdin = nil
	out, err := cmd.CombinedOutput()
	if err != nil {
		return string(out), fmt.Errorf("icacls %s failed: %w: %s", strings.Join(args, " "), err, trimOneLine(string(out), 300))
	}
	return string(out), nil
}

func utf16PtrToString(p *uint16) string {
	if p == nil {
		return ""
	}
	n := 0
	for *(*uint16)(unsafe.Add(unsafe.Pointer(p), uintptr(n)*2)) != 0 {
		n++
	}
	return syscall.UTF16ToString(unsafe.Slice(p, n))
}

func sidToString(sid unsafe.Pointer) (string, error) {
	if sid == nil {
		return "", fmt.Errorf("nil SID pointer")
	}
	var strPtr *uint16
	r1, _, err := procACLConvertSidToStringSidW.Call(uintptr(sid), uintptr(unsafe.Pointer(&strPtr)))
	if r1 == 0 {
		return "", fmt.Errorf("ConvertSidToStringSidW failed: %v", err)
	}
	defer procACLLocalFree.Call(uintptr(unsafe.Pointer(strPtr)))
	s := utf16PtrToString(strPtr)
	if s == "" {
		return "", fmt.Errorf("ConvertSidToStringSidW returned empty SID")
	}
	return s, nil
}

func currentUserSID() (string, error) {
	curProc, _, _ := procACLGetCurrentProcess.Call()
	var token syscall.Handle
	r1, _, err := procACLOpenProcessToken.Call(curProc, windowsTokenQuery, uintptr(unsafe.Pointer(&token)))
	if r1 == 0 {
		return "", fmt.Errorf("OpenProcessToken failed: %v", err)
	}
	defer syscall.CloseHandle(token)

	var needed uint32
	r1, _, err = procACLGetTokenInformation.Call(uintptr(token), windowsTokenUser, 0, 0, uintptr(unsafe.Pointer(&needed)))
	if needed == 0 {
		return "", fmt.Errorf("GetTokenInformation size query failed: %v", err)
	}
	buf := make([]byte, needed)
	r1, _, err = procACLGetTokenInformation.Call(
		uintptr(token), windowsTokenUser,
		uintptr(unsafe.Pointer(&buf[0])), uintptr(len(buf)),
		uintptr(unsafe.Pointer(&needed)),
	)
	if r1 == 0 {
		return "", fmt.Errorf("GetTokenInformation failed: %v", err)
	}
	tu := (*aclTokenUser)(unsafe.Pointer(&buf[0]))
	return sidToString(tu.User.Sid)
}

// inspectFileDACL returns every ACE in the file's DACL using SID strings (so
// checks are independent of localized Windows principal names) and whether
// the DACL is protected against inheritance.
func inspectFileDACL(path string) (entries []aclDACLEntry, protected bool, err error) {
	namePtr, err := syscall.UTF16PtrFromString(path)
	if err != nil {
		return nil, false, err
	}
	var dacl, sd uintptr
	rc, _, _ := procACLGetNamedSecurityInfoW.Call(
		uintptr(unsafe.Pointer(namePtr)),
		windowsSEFileObject,
		windowsDACLSecurityInfo,
		0, 0,
		uintptr(unsafe.Pointer(&dacl)),
		0,
		uintptr(unsafe.Pointer(&sd)),
	)
	if rc != 0 {
		return nil, false, fmt.Errorf("GetNamedSecurityInfoW failed: error %d", rc)
	}
	defer procACLLocalFree.Call(sd)
	if sd == 0 || dacl == 0 {
		return nil, false, nil
	}

	var control uint16
	var revision uint32
	r1, _, err := procACLGetSDControl.Call(
		sd,
		uintptr(unsafe.Pointer(&control)),
		uintptr(unsafe.Pointer(&revision)),
	)
	if r1 == 0 {
		return nil, false, fmt.Errorf("GetSecurityDescriptorControl failed: %v", err)
	}
	if control&windowsSEDACLPresent == 0 {
		return nil, false, nil
	}
	protected = control&windowsSEDACLProtected != 0

	var info aclSizeInformation
	r1, _, err = procACLGetAclInformation.Call(
		dacl,
		uintptr(unsafe.Pointer(&info)),
		unsafe.Sizeof(info),
		windowsACLSizeInformationCls,
	)
	if r1 == 0 {
		return nil, protected, fmt.Errorf("GetAclInformation failed: %v", err)
	}
	entries = make([]aclDACLEntry, 0, info.AceCount)
	for i := uint32(0); i < info.AceCount; i++ {
		var acePtr unsafe.Pointer
		r1, _, err = procACLGetAce.Call(dacl, uintptr(i), uintptr(unsafe.Pointer(&acePtr)))
		if r1 == 0 {
			return nil, protected, fmt.Errorf("GetAce(%d) failed: %v", i, err)
		}
		if acePtr == nil {
			return nil, protected, fmt.Errorf("GetAce(%d) returned nil", i)
		}
		hdr := (*aclACEHeader)(acePtr)
		if hdr.AceSize < 8 {
			return nil, protected, fmt.Errorf("ACE %d has short size %d", i, hdr.AceSize)
		}
		mask := *(*uint32)(unsafe.Add(acePtr, 4))
		sid, err := sidToString(unsafe.Add(acePtr, 8))
		if err != nil {
			return nil, protected, fmt.Errorf("ACE %d SID: %w", i, err)
		}
		entries = append(entries, aclDACLEntry{
			Sid:      sid,
			Mask:     mask,
			AceType:  hdr.AceType,
			AceFlags: hdr.AceFlags,
		})
	}
	return entries, protected, nil
}

func windowsFileAttributes(path string) (uint32, error) {
	p, err := syscall.UTF16PtrFromString(path)
	if err != nil {
		return 0, err
	}
	r1, _, lastErr := procACLGetFileAttributesW.Call(uintptr(unsafe.Pointer(p)))
	if uint32(r1) == windowsInvalidFileAttributes {
		return 0, lastErr
	}
	return uint32(r1), nil
}

// rejectReparsePath rejects a path if it or any existing ancestor is a
// symlink/junction/reparse point.
func rejectReparsePath(path string) error {
	abs, err := filepath.Abs(path)
	if err != nil {
		return err
	}
	vol := filepath.VolumeName(abs)
	rest := strings.TrimPrefix(abs, vol)
	cur := vol + string(filepath.Separator)
	if vol == "" {
		cur = string(filepath.Separator)
	}
	for _, part := range strings.Split(rest, string(filepath.Separator)) {
		if part == "" {
			continue
		}
		cur = filepath.Join(cur, part)
		attrs, err := windowsFileAttributes(cur)
		if err != nil {
			if os.IsNotExist(err) || strings.Contains(strings.ToLower(err.Error()), "cannot find") {
				return nil
			}
			// Continue checking only when the component is known absent.
			if _, statErr := os.Lstat(cur); os.IsNotExist(statErr) {
				return nil
			}
			return fmt.Errorf("inspect %s: %w", cur, err)
		}
		if attrs&windowsFileAttrReparsePoint != 0 {
			return fmt.Errorf("reparse point/junction rejected: %s", cur)
		}
	}
	return nil
}

func allowedPrivateKeySIDs(ownerSID string) map[string]bool {
	allowed := map[string]bool{
		"S-1-5-18":     true,
		"S-1-5-32-544": true,
	}
	if sid := normalizedSID(ownerSID); sid != "" && sid != "S-1-5-18" && sid != "S-1-5-32-544" {
		allowed[sid] = true
	}
	return allowed
}

func sortedSIDs(m map[string]bool) []string {
	out := make([]string, 0, len(m))
	for sid := range m {
		out = append(out, sid)
	}
	sort.Strings(out)
	return out
}

// managedACLCleanupArgs returns icacls /remove arguments for explicit ACEs
// outside the allowed whitelist, allowing a single /inheritance:r + remove +
// grant invocation without a separate /reset window.
func managedACLCleanupArgs(entries []aclDACLEntry) ([]string, bool) {
	var args []string
	removed := map[string]bool{}
	for _, e := range entries {
		if e.AceFlags&windowsInheritedACEFlag != 0 {
			continue // removed by /inheritance:r
		}
		sid := normalizedSID(e.Sid)
		switch e.AceType {
		case windowsAccessAllowedACEType:
			// Remove every explicit allow ACE first; /grant:r then recreates
			// the exact whitelist ACEs with canonical masks and OI|CI flags.
			key := "g:" + sid
			if !removed[key] {
				removed[key] = true
				args = append(args, "/remove:g", "*"+e.Sid)
			}
		case windowsAccessDeniedACEType:
			key := "d:" + sid
			if !removed[key] {
				removed[key] = true
				args = append(args, "/remove:d", "*"+e.Sid)
			}
		default:
			return nil, false
		}
	}
	return args, true
}

func runACLConverge(path string, allowed map[string]bool, grantArgs []string) error {
	entries, _, inspectErr := inspectFileDACL(path)
	cleanup := []string{}
	if inspectErr == nil {
		var ok bool
		cleanup, ok = managedACLCleanupArgs(entries)
		if !ok {
			if _, err := runICACLS(context.Background(), path, "/reset"); err != nil {
				return err
			}
			cleanup = nil
		}
	} else {
		if _, err := runICACLS(context.Background(), path, "/reset"); err != nil {
			return err
		}
	}
	args := []string{path, "/inheritance:r"}
	args = append(args, cleanup...)
	args = append(args, grantArgs...)
	if _, err := runICACLS(context.Background(), args...); err != nil {
		return err
	}
	return nil
}

// protectPrivateKey converges the DACL to exactly the explicit ownerSID,
// SYSTEM (S-1-5-18) and Administrators (S-1-5-32-544), deduplicated. When
// ownerSID is empty (service-managed keys) only SYSTEM+Administrators remain.
func protectPrivateKey(keyPath, ownerSID string) error {
	if err := rejectReparsePath(keyPath); err != nil {
		return err
	}
	allowedMap := allowedPrivateKeySIDs(ownerSID)
	var grants []string
	for _, sid := range sortedSIDs(allowedMap) {
		grants = append(grants, "/grant:r", "*"+sid+":F")
	}
	if err := runACLConverge(keyPath, allowedMap, grants); err != nil {
		return err
	}
	ok, detail, err := checkPrivateKeyProtection(keyPath, ownerSID)
	if err != nil {
		return fmt.Errorf("verify ACL after tighten: %w", err)
	}
	if !ok {
		return fmt.Errorf("ACL did not converge to whitelist: %s", detail)
	}
	return nil
}

func checkPrivateKeyProtection(keyPath, ownerSID string) (bool, string, error) {
	if err := rejectReparsePath(keyPath); err != nil {
		return false, err.Error(), nil
	}
	entries, protected, err := inspectFileDACL(keyPath)
	if err != nil {
		return false, "", err
	}
	allowed := allowedPrivateKeySIDs(ownerSID)
	if !protected {
		return false, fmt.Sprintf("%s DACL is not protected (inheritance not disabled)", keyPath), nil
	}
	if len(entries) != len(allowed) {
		return false, fmt.Sprintf("%s DACL has %d ACE(s), want exactly %d whitelist principals", keyPath, len(entries), len(allowed)), nil
	}
	seen := make(map[string]bool, len(entries))
	for _, e := range entries {
		if e.AceType != windowsAccessAllowedACEType {
			return false, fmt.Sprintf("%s has non-allow ACE type %d", keyPath, e.AceType), nil
		}
		if e.AceFlags != 0 {
			return false, fmt.Sprintf("%s has ACE flags 0x%02x (inherited or inheritance flags present)", keyPath, e.AceFlags), nil
		}
		sid := normalizedSID(e.Sid)
		if !allowed[sid] {
			return false, fmt.Sprintf("%s has disallowed ACE SID %s", keyPath, e.Sid), nil
		}
		if seen[sid] {
			return false, fmt.Sprintf("%s has duplicate ACE for SID %s", keyPath, e.Sid), nil
		}
		if e.Mask&windowsFileAllAccess != windowsFileAllAccess {
			return false, fmt.Sprintf("%s ACE %s mask 0x%x lacks full access", keyPath, e.Sid, e.Mask), nil
		}
		seen[sid] = true
	}
	for sid := range allowed {
		if !seen[sid] {
			return false, fmt.Sprintf("%s missing whitelist ACE for SID %s", keyPath, sid), nil
		}
	}
	return true, fmt.Sprintf("%s DACL protected with exactly %d whitelist ACEs (%s) full access", keyPath, len(allowed), strings.Join(allowedSIDsForDetail(ownerSID), ", ")), nil
}

func fileOwnerSID(path string) (string, error) {
	namePtr, err := syscall.UTF16PtrFromString(path)
	if err != nil {
		return "", err
	}
	var sd uintptr
	rc, _, _ := procACLGetNamedSecurityInfoW.Call(
		uintptr(unsafe.Pointer(namePtr)),
		windowsSEFileObject,
		windowsOWNERSecurityInfo,
		0, 0, 0, 0,
		uintptr(unsafe.Pointer(&sd)),
	)
	if rc != 0 {
		return "", fmt.Errorf("GetNamedSecurityInfoW(owner) failed: error %d", rc)
	}
	defer procACLLocalFree.Call(sd)
	if sd == 0 {
		return "", fmt.Errorf("GetNamedSecurityInfoW(owner) returned empty descriptor")
	}
	var ownerPtr unsafe.Pointer
	var defaulted uint32
	r1, _, lastErr := procACLGetSecurityDescriptorOwner.Call(
		sd,
		uintptr(unsafe.Pointer(&ownerPtr)),
		uintptr(unsafe.Pointer(&defaulted)),
	)
	if r1 == 0 {
		return "", fmt.Errorf("GetSecurityDescriptorOwner failed: %v", lastErr)
	}
	if ownerPtr == nil {
		return "", fmt.Errorf("security descriptor has no owner")
	}
	return sidToString(ownerPtr)
}

func isServiceKeyOwnerSID(sid string) bool {
	switch normalizedSID(sid) {
	case "S-1-5-18", "S-1-5-32-544":
		return true
	default:
		return false
	}
}

// protectServicePrivateKey converges a SYSTEM service private key to the
// strict 2-SID DACL (SYSTEM + Administrators only; no ownerSID) and, when the
// caller is elevated, ensures the file owner is Administrators or SYSTEM.
func protectServicePrivateKey(keyPath string) error {
	if err := rejectReparsePath(keyPath); err != nil {
		return err
	}
	if st, err := os.Lstat(keyPath); err != nil {
		return err
	} else if st.Mode()&os.ModeSymlink != 0 || !st.Mode().IsRegular() {
		return fmt.Errorf("service private key is not a regular non-symlink file: %s", keyPath)
	}
	if owner, err := fileOwnerSID(keyPath); err == nil && !isServiceKeyOwnerSID(owner) {
		if _, serr := runICACLS(context.Background(), keyPath, "/setowner", "*S-1-5-32-544"); serr != nil {
			if admin, aerr := isCurrentUserAdmin(); aerr == nil && admin {
				return fmt.Errorf("set service private key owner: %w", serr)
			}
			// Non-elevated fixtures/dry-runs cannot reassign ownership. The
			// deployed installer runs elevated and must pass the owner check.
		}
	}
	if err := protectPrivateKey(keyPath, ""); err != nil {
		return err
	}
	ok, detail, err := checkServicePrivateKeyProtection(keyPath)
	if err != nil {
		return fmt.Errorf("verify service private key ACL: %w", err)
	}
	if !ok {
		return fmt.Errorf("service private key ACL rejected: %s", detail)
	}
	return nil
}

// checkServicePrivateKeyProtection requires exactly SYSTEM + Administrators
// with full access (strict 2-SID, never ownerSID or any other principal).
// When running elevated, the file owner must also be SYSTEM or Administrators.
func checkServicePrivateKeyProtection(keyPath string) (bool, string, error) {
	ok, detail, err := checkPrivateKeyProtection(keyPath, "")
	if err != nil || !ok {
		return ok, detail, err
	}
	admin, aerr := isCurrentUserAdmin()
	if aerr != nil {
		return false, "", aerr
	}
	if admin {
		owner, oerr := fileOwnerSID(keyPath)
		if oerr != nil {
			return false, "", oerr
		}
		if !isServiceKeyOwnerSID(owner) {
			return false, fmt.Sprintf("%s owner SID %s must be SYSTEM or BUILTIN\\Administrators", keyPath, owner), nil
		}
	}
	return true, detail + "; strict 2-SID service key", nil
}

func allowedSIDsForDetail(ownerSID string) []string {
	m := allowedPrivateKeySIDs(ownerSID)
	out := make([]string, 0, len(m))
	for sid := range m {
		out = append(out, sid)
	}
	sort.Strings(out)
	return out
}

func managedAllowedSIDs(ownerSID string) map[string]bool {
	allowed := map[string]bool{
		"S-1-5-18":     true,
		"S-1-5-32-544": true,
	}
	if sid := normalizedSID(ownerSID); sid != "" && sid != "S-1-5-18" && sid != "S-1-5-32-544" {
		allowed[sid] = true
	}
	return allowed
}

// protectManagedPath tightens an administrator/SYSTEM-only managed directory
// or file. The original user (ownerSID), when present, receives read-only
// access at most; write access is reserved to SYSTEM and Administrators.
func protectManagedPath(path string, isDir bool, ownerSID string) error {
	if err := rejectReparsePath(path); err != nil {
		return err
	}
	var grants []string
	if isDir {
		grants = append(grants,
			"/grant:r", "*S-1-5-18:(OI)(CI)F",
			"/grant:r", "*S-1-5-32-544:(OI)(CI)F",
		)
	} else {
		grants = append(grants,
			"/grant:r", "*S-1-5-18:F",
			"/grant:r", "*S-1-5-32-544:F",
		)
	}
	if sid := normalizedSID(ownerSID); sid != "" && sid != "S-1-5-18" && sid != "S-1-5-32-544" {
		if isDir {
			grants = append(grants, "/grant:r", "*"+sid+":(OI)(CI)RX")
		} else {
			grants = append(grants, "/grant:r", "*"+sid+":R")
		}
	}
	if err := runACLConverge(path, managedAllowedSIDs(ownerSID), grants); err != nil {
		return err
	}
	ok, detail, err := checkManagedPathACL(path, isDir, ownerSID)
	if err != nil {
		return fmt.Errorf("verify managed ACL: %w", err)
	}
	if !ok {
		return fmt.Errorf("managed ACL did not converge: %s", detail)
	}
	return nil
}

func checkManagedPathACL(path string, isDir bool, ownerSID string) (bool, string, error) {
	if err := rejectReparsePath(path); err != nil {
		return false, err.Error(), nil
	}
	entries, protected, err := inspectFileDACL(path)
	if err != nil {
		return false, "", err
	}
	if !protected {
		return false, fmt.Sprintf("%s DACL is not protected (inheritance not disabled)", path), nil
	}
	allowed := managedAllowedSIDs(ownerSID)
	owner := normalizedSID(ownerSID)
	seen := map[string]bool{}
	for _, e := range entries {
		if e.AceType != windowsAccessAllowedACEType {
			return false, fmt.Sprintf("%s has non-allow ACE type %d", path, e.AceType), nil
		}
		if e.AceFlags&windowsInheritedACEFlag != 0 {
			return false, fmt.Sprintf("%s has inherited ACE flags 0x%02x", path, e.AceFlags), nil
		}
		if isDir {
			if e.AceFlags != windowsObjectInheritFlags {
				return false, fmt.Sprintf("%s directory ACE flags 0x%02x must be exactly OI|CI (0x03)", path, e.AceFlags), nil
			}
		} else if e.AceFlags != 0 {
			return false, fmt.Sprintf("%s has unexpected file ACE flags 0x%02x", path, e.AceFlags), nil
		}
		sid := normalizedSID(e.Sid)
		if !allowed[sid] {
			return false, fmt.Sprintf("%s has disallowed managed ACE SID %s", path, e.Sid), nil
		}
		if seen[sid] {
			return false, fmt.Sprintf("%s has duplicate ACE for SID %s", path, e.Sid), nil
		}
		seen[sid] = true
		if sid == "S-1-5-18" || sid == "S-1-5-32-544" {
			if e.Mask&windowsFileAllAccess != windowsFileAllAccess {
				return false, fmt.Sprintf("%s privileged ACE %s mask 0x%x lacks full access", path, e.Sid, e.Mask), nil
			}
		} else if owner != "" && sid == owner {
			if e.Mask&windowsFileWriteMask != 0 {
				return false, fmt.Sprintf("%s owner ACE %s has write access mask 0x%x", path, e.Sid, e.Mask), nil
			}
		} else {
			return false, fmt.Sprintf("%s has unexpected managed ACE SID %s", path, e.Sid), nil
		}
	}
	if !seen["S-1-5-18"] || !seen["S-1-5-32-544"] {
		return false, fmt.Sprintf("%s missing SYSTEM/Administrators full access ACE", path), nil
	}
	return true, fmt.Sprintf("%s managed DACL protected (write only SYSTEM+Administrators)", path), nil
}

func checkKnownHostsNotWritableByOthers(path, ownerSID string) (bool, string, error) {
	entries, _, err := inspectFileDACL(path)
	if err != nil {
		return false, "", err
	}
	allowedWrite := map[string]bool{
		"S-1-5-18":     true,
		"S-1-5-32-544": true,
	}
	if sid := normalizedSID(ownerSID); sid != "" {
		allowedWrite[sid] = true
	}
	for _, e := range entries {
		if e.AceType != windowsAccessAllowedACEType {
			continue
		}
		if e.Mask&windowsFileWriteMask == 0 {
			continue
		}
		if !allowedWrite[normalizedSID(e.Sid)] {
			return false, fmt.Sprintf("%s grants write access to non-owner principal %s (mask 0x%x)", path, e.Sid, e.Mask), nil
		}
	}
	parent := filepath.Dir(path)
	if err := rejectReparsePath(parent); err != nil {
		return false, fmt.Sprintf("known_hosts parent %s: %v", parent, err), nil
	}
	if st, err := os.Lstat(parent); err != nil || !st.IsDir() || st.Mode()&os.ModeSymlink != 0 {
		return false, fmt.Sprintf("known_hosts parent %s is not a real directory", parent), nil
	}
	parentEntries, _, err := inspectFileDACL(parent)
	if err != nil {
		return false, "", err
	}
	for _, e := range parentEntries {
		if e.AceType != windowsAccessAllowedACEType {
			continue
		}
		if e.Mask&windowsFileWriteMask == 0 {
			continue
		}
		if !allowedWrite[normalizedSID(e.Sid)] {
			return false, fmt.Sprintf("%s parent directory %s grants write/delete-child access to non-owner principal %s (mask 0x%x)", path, parent, e.Sid, e.Mask), nil
		}
	}
	return true, fmt.Sprintf("%s has no non-owner write ACE (file or parent directory)", path), nil
}

// precheckManagedConfigRead is the defense-in-depth Lstat/ACL check performed
// before --as-service reads client.json. It rejects reparse paths, non-regular
// files, and write/delete-child ACEs for principals other than SYSTEM,
// Administrators, or the current process user.
func precheckManagedConfigRead(path string) error {
	if strings.TrimSpace(path) == "" {
		return fmt.Errorf("managed config path is empty")
	}
	if err := rejectReparsePath(path); err != nil {
		return err
	}
	st, err := os.Lstat(path)
	if err != nil {
		return fmt.Errorf("managed config unavailable: %w", err)
	}
	if st.Mode()&os.ModeSymlink != 0 || !st.Mode().IsRegular() {
		return fmt.Errorf("managed config %s is not a regular non-symlink file", path)
	}
	entries, _, err := inspectFileDACL(path)
	if err != nil {
		return fmt.Errorf("managed config ACL: %w", err)
	}
	allowedWrite := map[string]bool{
		"S-1-5-18":     true,
		"S-1-5-32-544": true,
	}
	if currentSID, cerr := currentUserSID(); cerr == nil {
		allowedWrite[normalizedSID(currentSID)] = true
	}
	for _, e := range entries {
		if e.AceType != windowsAccessAllowedACEType {
			continue
		}
		if e.Mask&windowsFileWriteMask == 0 {
			continue
		}
		if !allowedWrite[normalizedSID(e.Sid)] {
			return fmt.Errorf("managed config %s writable by non-authorized principal %s (mask 0x%x)", path, e.Sid, e.Mask)
		}
	}
	return nil
}

func resolveInstallOwnerSID(opts *commonOptions) (string, error) {
	if sid := normalizedSID(opts.ownerSID); sid != "" {
		return sid, nil
	}
	return currentUserSID()
}

func effectiveOwnerSID(opts *commonOptions, keyPath string) (string, error) {
	if isPathUnder(keyPath, managedDataDirFunc()) {
		return "", nil
	}
	if strings.TrimSpace(opts.ownerSID) != "" {
		return normalizedSID(opts.ownerSID), nil
	}
	return currentUserSID()
}

func isPathUnder(path, dir string) bool {
	if dir == "" {
		return false
	}
	absPath, err := filepath.Abs(path)
	if err != nil {
		return false
	}
	absDir, err := filepath.Abs(dir)
	if err != nil {
		return false
	}
	rel, err := filepath.Rel(strings.ToLower(absDir), strings.ToLower(absPath))
	if err != nil {
		return false
	}
	return rel != "." && !strings.HasPrefix(rel, ".."+string(filepath.Separator)) && rel != ".."
}
