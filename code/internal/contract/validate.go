package contract

import "regexp"

// Shared wire identity and loopback reverse-tunnel port constants.
const (
	TunnelUserName   = "tunnel-r"
	TunnelListenPort = 2222
)

// IsValidSlot reports whether s is a canonical slot address 127.0.1.1..254.
// Regex is compiled locally so package contract keeps zero global variables.
func IsValidSlot(s string) bool {
	return regexp.MustCompile(`^127\.0\.1\.([1-9]|[1-9][0-9]|1[0-9]{2}|2[0-4][0-9]|25[0-4])$`).MatchString(s)
}

// IsValidSlotAddr reports whether s is a canonical "127.0.1.1..254:2222".
func IsValidSlotAddr(s string) bool {
	return regexp.MustCompile(`^127\.0\.1\.([1-9]|[1-9][0-9]|1[0-9]{2}|2[0-4][0-9]|25[0-4]):2222$`).MatchString(s)
}
