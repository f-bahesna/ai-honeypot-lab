// Package honeypot implements low-interaction decoy services.
//
// WHAT: fake SSH and HTTP services with no real users. Anyone who connects is
// by definition suspicious, so every interaction becomes a security event.
// WHY:  low interaction keeps the risk near zero: nothing the attacker sends
// is ever executed, and there is no real shell or file system to take over.
// HOW:  each service records what it sees (connection, credentials, request)
// and answers with a believable rejection.
package honeypot

import "net"

func splitAddr(a string) (ip, port string) {
	ip, port, err := net.SplitHostPort(a)
	if err != nil {
		return a, ""
	}
	return ip, port
}
