package events

import "regexp"

// MITRE ATT&CK techniques that the lab assigns itself. Attack signatures carry
// their own IDs in internal/honeypot/rules.yaml.
const (
	AttackValidAccounts     = "T1078"     // used a stolen password
	AttackBruteForce        = "T1110"     // tried to log in
	AttackCredentialsInFile = "T1552.001" // took the fake /.env
	AttackAI                = "T1588.007" // uses AI for the attack
)

var (
	attackIDPattern = regexp.MustCompile(`^T\d{4}(\.\d{3})?$`)

	// attackNames are the official names, https://attack.mitre.org/techniques/.
	attackNames = map[string]string{
		"T1059":                 "Command and Scripting Interpreter",
		AttackValidAccounts:     "Valid Accounts",
		"T1083":                 "File and Directory Discovery",
		AttackBruteForce:        "Brute Force",
		"T1190":                 "Exploit Public-Facing Application",
		AttackCredentialsInFile: "Unsecured Credentials: Credentials In Files",
		AttackAI:                "Obtain Capabilities: Artificial Intelligence",
		"T1595.003":             "Active Scanning: Wordlist Scanning",
	}
)

// ValidAttackID reports whether id looks like T1190 or T1595.003.
func ValidAttackID(id string) bool { return attackIDPattern.MatchString(id) }

// AttackName returns the official name, or "" for a technique this lab does
// not use itself (a custom rule may name any).
func AttackName(id string) string { return attackNames[id] }
