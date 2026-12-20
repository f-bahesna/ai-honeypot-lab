// Package intel is the lab's vulnerability intelligence: a local CVE feed,
// the CISA KEV list, and version matching.
//
// WHAT: given "openssh 9.1", return the CVEs in the feed that affect it.
// WHY:  a version string alone means nothing; joined with CVE data it
//
//	becomes a ranked to-do list ("patch this first").
//
// HOW:  the feed is a small local JSON file (no live API calls, so results
//
//	do not change under the learner). KEV membership comes from the
//	feed, or from the official CISA file if `make intel-update` saved one.
package intel

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"regexp"
	"sort"
	"strconv"
	"strings"
)

// MaxFileBytes bounds every file this package reads.
// The full CISA KEV catalog is about 1.5 MB.
const MaxFileBytes = 32 << 20

var (
	cvePattern     = regexp.MustCompile(`^CVE-\d{4}-\d{4,}$`)
	productPattern = regexp.MustCompile(`^[a-z0-9_]{2,64}$`)
	versionPattern = regexp.MustCompile(`^\d+(\.\d+)*(p\d+)?$`)
)

// Range is one affected version range: from <= version < below.
// An empty From means "every version before Below".
type Range struct {
	From  string `json:"from,omitempty"`
	Below string `json:"below"`
}

// CVE is one entry of the feed.
type CVE struct {
	ID        string `json:"id"`
	Name      string `json:"name,omitempty"`
	Product   string `json:"product"`
	Component string `json:"component"`
	// ClientOnly marks flaws in client programs (for example ssh-agent).
	// A server's banner shows the server version, which says little about
	// the client software on that machine, so such a match is weak.
	ClientOnly bool    `json:"client_only,omitempty"`
	Affected   []Range `json:"affected"`
	CVSS       float64 `json:"cvss"`
	KEV        bool    `json:"kev"`
	Summary    string  `json:"summary"`
}

// Feed is the whole CVE file.
type Feed struct {
	Source string `json:"source"`
	CVEs   []CVE  `json:"cves"`
}

// LoadFeed reads and validates a feed file. Every problem is reported at once.
func LoadFeed(path string) (*Feed, error) {
	var f Feed
	if err := readJSON(path, &f); err != nil {
		return nil, err
	}
	var errs []error
	for i, c := range f.CVEs {
		bad := func(msg string) { errs = append(errs, fmt.Errorf("cves[%d] %s: %s", i, c.ID, msg)) }
		if !cvePattern.MatchString(c.ID) {
			bad("id must look like CVE-2024-6387")
		}
		if !productPattern.MatchString(c.Product) {
			bad("product must be lowercase letters, digits, underscore")
		}
		if c.CVSS < 0 || c.CVSS > 10 {
			bad("cvss must be 0.0 to 10.0")
		}
		if len(c.Affected) == 0 {
			bad("affected needs at least one range")
		}
		for _, r := range c.Affected {
			if !versionPattern.MatchString(r.Below) || (r.From != "" && !versionPattern.MatchString(r.From)) {
				bad(fmt.Sprintf("bad range %+v (versions look like 9.8p1 or 2.4.50)", r))
			} else if r.From != "" && CompareVersions(r.From, r.Below) >= 0 {
				bad(fmt.Sprintf("range %+v: from must be lower than below", r))
			}
		}
	}
	if err := errors.Join(errs...); err != nil {
		return nil, err
	}
	return &f, nil
}

// Match returns the CVEs affecting product at version, highest CVSS first.
// kev, if not nil, replaces each CVE's own KEV flag (fresher data wins).
func (f *Feed) Match(product, version string, kev map[string]bool) []CVE {
	if !versionPattern.MatchString(version) {
		return nil
	}
	var out []CVE
	for _, c := range f.CVEs {
		if c.Product != product || !affected(c.Affected, version) {
			continue
		}
		if kev != nil {
			c.KEV = kev[c.ID]
		}
		out = append(out, c)
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].CVSS > out[j].CVSS })
	return out
}

func affected(ranges []Range, v string) bool {
	for _, r := range ranges {
		if (r.From == "" || CompareVersions(v, r.From) >= 0) && CompareVersions(v, r.Below) < 0 {
			return true
		}
	}
	return false
}

// CompareVersions compares versions such as "9.3p2" and "9.10".
// Numbers are compared as numbers (9.10 > 9.9), a missing part counts as 0,
// and the OpenSSH "pN" patch level is one more number (9.3 < 9.3p1 < 9.3p2).
// It returns -1, 0 or 1.
func CompareVersions(a, b string) int {
	pa, pb := parts(a), parts(b)
	for i := 0; i < max(len(pa), len(pb)); i++ {
		x, y := at(pa, i), at(pb, i)
		if x != y {
			if x < y {
				return -1
			}
			return 1
		}
	}
	return 0
}

func parts(v string) []int {
	v = strings.Replace(v, "p", ".", 1)
	var out []int
	for _, s := range strings.Split(v, ".") {
		n, _ := strconv.Atoi(s) // validated by versionPattern before use
		out = append(out, n)
	}
	return out
}

func at(p []int, i int) int {
	if i < len(p) {
		return p[i]
	}
	return 0
}

// LoadKEV reads the CISA Known Exploited Vulnerabilities catalog
// (known_exploited_vulnerabilities.json) and returns its CVE IDs.
func LoadKEV(path string) (map[string]bool, error) {
	var cat struct {
		CatalogVersion  string `json:"catalogVersion"`
		Vulnerabilities []struct {
			CveID string `json:"cveID"`
		} `json:"vulnerabilities"`
	}
	if err := readJSON(path, &cat); err != nil {
		return nil, err
	}
	if len(cat.Vulnerabilities) == 0 {
		return nil, fmt.Errorf("%s: no vulnerabilities; is this the CISA KEV file?", path)
	}
	out := make(map[string]bool, len(cat.Vulnerabilities))
	for _, v := range cat.Vulnerabilities {
		if cvePattern.MatchString(v.CveID) {
			out[v.CveID] = true
		}
	}
	return out, nil
}

func readJSON(path string, v any) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, MaxFileBytes+1))
	if err != nil {
		return err
	}
	if len(b) > MaxFileBytes {
		return fmt.Errorf("%s: larger than %d MiB", path, MaxFileBytes>>20)
	}
	if err := json.Unmarshal(b, v); err != nil {
		return fmt.Errorf("%s: %w", path, err)
	}
	return nil
}
