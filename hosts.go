package main

import (
	"bufio"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strings"
)

// defaultHostsPaths returns the hosts files consulted, in order.
func defaultHostsPaths() []string {
	if runtime.GOOS == "windows" {
		root := os.Getenv("SystemRoot")
		if root == "" {
			root = `C:\Windows`
		}
		return []string{filepath.Join(root, "System32", "drivers", "etc", "hosts")}
	}
	return []string{"/etc/hosts"}
}

// lookupHostsAll resolves name from the given hosts files and returns every
// address listed, in file order with IPv4 entries first.
//
// Returning all of them matters: a hosts entry may pin several addresses, and
// reporting only the first would turn a redundant setup into a single point of
// failure. The ordering matches what Go's own resolver produces for hosts
// lookups (IPv4 before IPv6), so behaviour stays predictable.
func lookupHostsAll(name string, paths []string) []string {
	name = strings.ToLower(strings.TrimSuffix(name, "."))

	var v4, v6 []string
	seen := make(map[string]bool)

	for _, path := range paths {
		f, err := os.Open(path)
		if err != nil {
			continue
		}
		sc := bufio.NewScanner(f)
		for sc.Scan() {
			line := sc.Text()
			// A "#" starts a comment anywhere on the line.
			if i := strings.IndexByte(line, '#'); i >= 0 {
				line = line[:i]
			}
			fields := strings.Fields(line)
			if len(fields) < 2 {
				continue
			}
			addr := fields[0]
			ip := net.ParseIP(addr)
			if ip == nil {
				continue
			}
			for _, candidate := range fields[1:] {
				if strings.ToLower(strings.TrimSuffix(candidate, ".")) != name {
					continue
				}
				if seen[addr] {
					break
				}
				seen[addr] = true
				if ip.To4() != nil {
					v4 = append(v4, addr)
				} else {
					v6 = append(v6, addr)
				}
				break
			}
		}
		f.Close()
	}
	return append(v4, v6...)
}

// lookupHosts returns the first address for name, or false if there is none.
func lookupHosts(name string, paths []string) (string, bool) {
	addrs := lookupHostsAll(name, paths)
	if len(addrs) == 0 {
		return "", false
	}
	return addrs[0], true
}

// resolveConnectAddrs works out the addresses to dial for a host:port pair.
//
// Precedence: an explicit -upstream-addr wins, then the hosts file (so users who
// pin names there keep working), then the system resolver. Only the system
// resolver leaks the name in plaintext DNS, which is why pinning is worth
// supporting at all.
func resolveConnectAddrs(host, port, override string, hostsPaths []string) (addrs []string, source string) {
	return resolveConnectAddrsWithList(host, port, override, nil, hostsPaths)
}

func resolveConnectAddrsWithList(host, port, override string, explicit []string, hostsPaths []string) (addrs []string, source string) {
	if len(explicit) > 0 {
		return append([]string(nil), explicit...), "upstream-addrs"
	}
	if override != "" {
		return []string{override}, "upstream-addr"
	}
	if ips := lookupHostsAll(host, hostsPaths); len(ips) > 0 {
		out := make([]string, len(ips))
		for i, ip := range ips {
			out[i] = net.JoinHostPort(ip, port)
		}
		return out, "hosts"
	}
	// Leave the name alone and let the dialer resolve it; this keeps
	// net.Dialer's Happy Eyeballs behaviour and its own failover.
	return []string{net.JoinHostPort(host, port)}, "dns"
}

func describeAddrSource(src string) string {
	switch src {
	case "upstream-addr":
		return "-upstream-addr"
	case "upstream-addrs":
		return "-upstream-addrs"
	case "hosts":
		return "hosts file"
	case "dns":
		return "system DNS"
	default:
		return src
	}
}
