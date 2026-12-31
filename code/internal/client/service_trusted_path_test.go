package client

import (
	"errors"
	"os"
	"testing"
)

func validRootFS() map[string]trustedPathStat {
	return map[string]trustedPathStat{
		"/usr/bin/ssh": {Mode: 0o755, UID: 0, HasUID: true},
		"/usr/bin":     {Mode: os.ModeDir | 0o755, UID: 0, HasUID: true},
		"/usr":         {Mode: os.ModeDir | 0o755, UID: 0, HasUID: true},
		"/":            {Mode: os.ModeDir | 0o755, UID: 0, HasUID: true},
	}
}

func lstatFromMap(fs map[string]trustedPathStat) func(string) (trustedPathStat, error) {
	return func(p string) (trustedPathStat, error) {
		st, ok := fs[p]
		if !ok {
			return trustedPathStat{}, os.ErrNotExist
		}
		return st, nil
	}
}

func TestLinuxTrustedServiceBinaryChainAcceptsRootOwnedNoWrite(t *testing.T) {
	if err := validateLinuxTrustedBinaryChain("/usr/bin/ssh", lstatFromMap(validRootFS())); err != nil {
		t.Fatalf("valid root-owned chain rejected: %v", err)
	}
}

func TestLinuxTrustedServiceBinaryChainRejectsNonRootAndWritable(t *testing.T) {
	cases := []struct {
		name   string
		mutate func(map[string]trustedPathStat)
	}{
		{"non-root file", func(fs map[string]trustedPathStat) {
			st := fs["/usr/bin/ssh"]
			st.UID = 1000
			fs["/usr/bin/ssh"] = st
		}},
		{"file mode 0777", func(fs map[string]trustedPathStat) {
			st := fs["/usr/bin/ssh"]
			st.Mode = 0o777
			fs["/usr/bin/ssh"] = st
		}},
		{"file mode 0666", func(fs map[string]trustedPathStat) {
			st := fs["/usr/bin/ssh"]
			st.Mode = 0o666
			fs["/usr/bin/ssh"] = st
		}},
		{"file is symlink", func(fs map[string]trustedPathStat) {
			st := fs["/usr/bin/ssh"]
			st.Mode = os.ModeSymlink | 0o777
			fs["/usr/bin/ssh"] = st
		}},
		{"parent non-root", func(fs map[string]trustedPathStat) {
			st := fs["/usr/bin"]
			st.UID = 1000
			fs["/usr/bin"] = st
		}},
		{"parent group writable", func(fs map[string]trustedPathStat) {
			st := fs["/usr"]
			st.Mode = os.ModeDir | 0o775
			fs["/usr"] = st
		}},
		{"parent is symlink", func(fs map[string]trustedPathStat) {
			st := fs["/usr/bin"]
			st.Mode = os.ModeSymlink | 0o777
			fs["/usr/bin"] = st
		}},
		{"root dir group writable", func(fs map[string]trustedPathStat) {
			fs["/"] = trustedPathStat{Mode: os.ModeDir | 0o775, UID: 0, HasUID: true}
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			fs := validRootFS()
			tc.mutate(fs)
			if err := validateLinuxTrustedBinaryChain("/usr/bin/ssh", lstatFromMap(fs)); err == nil {
				t.Fatalf("%s accepted", tc.name)
			}
		})
	}
	if err := validateLinuxTrustedBinaryChain("/usr/bin/ssh", func(string) (trustedPathStat, error) {
		return trustedPathStat{}, errors.New("stat failed")
	}); err == nil {
		t.Fatalf("stat failure accepted")
	}
	if err := validateLinuxTrustedBinaryChain("usr/bin/ssh", lstatFromMap(validRootFS())); err == nil {
		t.Fatalf("relative trusted path accepted")
	}
}

func TestLinuxTrustedServiceOverrideExactMatch(t *testing.T) {
	trusted := "/usr/bin/ssh"
	for _, ok := range []string{"", trusted, "/usr/bin/./ssh"} {
		got, err := resolveLinuxTrustedServiceBinary(ok, trusted, "ssh_bin")
		if err != nil || got != trusted {
			t.Fatalf("override %q = %q, %v; want %q", ok, got, err, trusted)
		}
	}
	for _, bad := range []string{"/bin/ssh", "/usr/local/bin/ssh", "/usr/bin/ssh/../../tmp/ssh", "usr/bin/ssh", "/usr/bin/ssh-client"} {
		if _, err := resolveLinuxTrustedServiceBinary(bad, trusted, "ssh_bin"); err == nil {
			t.Fatalf("override %q accepted", bad)
		}
	}
}
