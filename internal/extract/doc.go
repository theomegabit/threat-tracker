// Package extract turns the text of a stored item into structured facts: CVE
// ids, ATT&CK techniques, threat actors and campaigns, and indicators of
// compromise (IOCs). Design §6.
//
// # Where it runs
//
// The worker runs extraction for every item the pipeline has just stored
// (sources.Pipeline.AfterStore) and, in a bounded backfill job, for every item
// whose tt.items.extracted_version is below Version. Raising Version re-extracts
// everything. Saving an item's result is idempotent: it replaces the item's CVE,
// technique and actor links and its item_iocs rows with source = 'regex', never
// duplicates a row and never touches rows with source = 'llm'.
//
// # Input and caps
//
// The input is the item's title plus the plain text of text_sanitized (tags
// stripped, block elements become line breaks) and the targets of its links. The
// item's own canonical URL is never an IOC. Work per item is bounded: at most
// MaxInputBytes (256 KiB) of text, 1 MiB of stored HTML, MaxHrefs (200) links of
// at most 2048 bytes, MaxIOCs (500) IOCs (the most confident are kept), MaxCVEs
// (200), MaxTechniques (100), 50 actors, and a Budget of 2 seconds of wall-clock
// time after which what was found so far is returned. All patterns are Go RE2
// (linear time); nothing found in content is ever fetched, and values are stored
// as data only.
//
// # Refanging
//
// The text is refanged before extraction. Forms undone (case-insensitive):
//
//	hxxp  hxxps  h**p  h**ps  hXXp          -> http  https
//	http[s]  http(s)                         -> https
//	[://]  (://)  {://}  [:]//               -> ://
//	[:]  (:)  {:}                            -> :
//	[.]  (.)  {.}  [ . ]  \.                 -> .
//	[dot]  (dot)  {dot}  [DOT]               -> .
//	[@]  (@)  {@}  [at]  (at)  {at}          -> @
//	[/]  (/)  {/}                            -> /
//	U+3002 (ideographic full stop)           -> .
//	zero-width characters, soft hyphen       -> removed; no-break space -> space
//
// A bare " dot " or " at " is not rewritten. An IOC that was found only in
// defanged form gets a confidence bonus (see Confidence below).
//
// # What is extracted
//
//   - CVE: CVE-YYYY-NNNN+ (any case, any dash, 1999-2099), upper-cased.
//   - ATT&CK techniques: T\d{4}(\.\d{3})? (and ".../techniques/T1059/001" in a
//     link), kept only when the id is an enterprise technique in the reference
//     data. ICS and mobile ids (T08xx and similar) are therefore not extracted.
//   - Actors and campaigns: dictionary match on ATT&CK groups and campaigns plus
//     MISP threat-actor names and synonyms, folded to one canonical name (see
//     actors.go for the case and common-word rules).
//   - ipv4, ipv6, domain, url, md5, sha1, sha256, sha512, filename, filepath,
//     registry, email, btc, eth, xmr, asn, location. Stored in tt.iocs as
//     (type, value_norm): domains, emails, hashes, file names, registry keys and
//     Windows paths lower-case; IPv6 in canonical compressed form; URLs with
//     lower-case scheme and host, the default port and fragment and any user info
//     removed; Unix paths and wallet addresses as written (case matters); ASNs as
//     "AS15169"; locations as the lower-case canonical name.
//
// Notable per-type rules: a registry key starts with HKLM\, HKCU\, HKCR\, HKU\,
// HKCC\ or HKEY_*\ and is stored with the full hive name; Windows paths are a
// drive letter, %VAR% or UNC path and end at the first space except inside a few
// well-known directory names ("Program Files", "Documents and Settings"...);
// Unix paths must start in a well-known root directory (/etc /tmp /var /usr /opt
// /home /root ...); bitcoin legacy addresses are checked by their base58 checksum,
// bech32 addresses by theirs, Monero addresses by their Keccak checksum, Ethereum
// addresses must have at least four distinct hex digits; an ASN is "AS" or "ASN"
// plus digits, and the reserved, documentation and private-use numbers are dropped.
//
// # False-positive filters
//
//   - IPs: private, loopback, link-local, CGNAT, multicast, reserved,
//     documentation and benchmark ranges are dropped (the egress proxy's list, see
//     filters.go); IPv6 must be in 2000::/3 outside the special-purpose blocks;
//     a dotted number is not an IPv4 when it is part of a longer dotted number,
//     follows "v", "version", "build", "before", "through", "kernel" and similar
//     words, is followed by "and below"/"or earlier" and similar, or ends in
//     ".0.0.0".
//   - Domains need a valid public suffix whose top-level domain is in the ICANN
//     section of the public suffix list, and must not be a public suffix
//     themselves. The item's own domain (the registered domain of the source's
//     URL and of the item's URL), the shipped benign list (filters.go: vendors,
//     standards bodies, US government sites, social networks) and the operator's
//     extraction.benign_domains are dropped together with their subdomains, URLs
//     and emails. A "hosting" list (code hosting, file sharing, shorteners,
//     free mail) drops only the bare domain: a URL or an email address on such a
//     service is kept.
//   - File names versus domains: ".com" is never a file extension. A two-label
//     name ending in a TLD that is also a common file extension (zip mov md sh py
//     pl so rs cc pm ai ps ml fs cl) is not a domain ("readme.md", "update.zip")
//     unless it was defanged or is the host of a URL; with three or more labels it
//     is a domain with a lower confidence. "evil.sh" and "run.py" are reported as
//     file names, at a lower confidence. Names written like code namespaces
//     (System.Net, Microsoft.Win32) are not domains. "Node.js"-style product names
//     are not file names. A name in a percent escape ("%3f.php") is not a file name.
//   - Hashes: no more than a few distinct characters, not all digits, not all
//     letters, not directly after a "commit" or in a code-hosting URL.
//   - Placeholder paths such as C:\Users\<USER>\ are skipped.
//
// # Confidence
//
// See finish in extract.go: base confidence per type (hashes 0.85-0.95, URLs
// 0.85, IPs 0.80, registry keys and wallets 0.75, domains and emails 0.70, ASNs
// 0.60, file names and paths 0.50, locations 0.40), plus 0.10 when the value
// appears only defanged, minus 0.25 when it appears only in link targets, minus
// 0.20 when every occurrence is ambiguous (a domain with a file-like TLD, a file
// name whose extension is also a TLD, a hash right after a "/", a location that
// is also an ordinary word); clamped to [0.05, 0.99].
//
// # Reference data
//
// A snapshot of ATT&CK enterprise techniques, groups and campaigns, MISP galaxy
// threat actors and the public suffix list is bundled (data/refdata.json.gz;
// sources, versions and licences in data/NOTICE.txt) and is the only reference
// data the extractor ever uses. It changes only with a release: `make refdata`
// builds a new snapshot from the upstream files (the one place that downloads
// them, run by a person) and the change is reviewed in a pull request like code.
// The running program fetches nothing, stores no reference data and never reads
// any from outside the binary, so no downloaded file can influence extraction
// at run time.
//
// `make refdata` (cmd/gen-refdata) builds the candidate with Build (parse, size
// and count bounds, at most 100 names per actor, at most 200 names starting with
// the same word: Validate) and then runs ReviewSnapshot (refcheck.go) against the
// snapshot committed now, and prints a review report for the pull request:
//
//   - counts and churn per dataset (techniques, actors and campaigns, names,
//     public suffix rules), and the actors and names added and removed;
//   - warnings for new names that fail the quality rules: made only of ordinary
//     words, holding a common product, vendor or advisory word ("Microsoft
//     Exchange", "Patch Tuesday"), holding a digit, shorter than three
//     characters, or a lone lower-case word;
//   - public suffix rules added, removed and moved between the ICANN and private
//     sections, new wildcard and exception rules, a warning for a new wildcard
//     directly under a one-label suffix ("*.com"), and the result for each canary
//     host (evil.com, example.co.uk, foo.github.io ...);
//   - warnings when a change is bigger than a normal update (techniques +/-25 or
//     10%, new actors 60 or 10%, new or removed names 200 or 15%, suffix rules
//     +/-100 or 5%).
//
// Hard failures make the tool exit non-zero and write nothing: the candidate does
// not parse or is out of bounds, it shrank by a fifth or more, or a canary host
// lost its registrable domain. Warnings are for the reviewer, who must look at
// each before the snapshot is merged. Names that are already in the committed
// snapshot are never flagged again (15 of them would fail the ordinary-words rule:
// "Equation Group", "Cobalt Group", "Silence group" ...). `gen-refdata -check DIR`
// does the same from local upstream files, writes nothing and needs no network;
// CI and the end-to-end suite use it.
//
// # Time budget
//
// One item gets Budget (2 s) of wall-clock time. Hostile input cannot stretch it:
// the reference data is prepared once, when it is loaded (Validate), not per item;
// the names that start with the same word are capped (200), and the matcher looks
// at the clock every 64 comparisons inside that loop; a URL candidate over 2,304
// bytes is dropped before trimming and trimming is linear; CVEs, techniques and
// candidate IOCs stop being collected at their caps, and each of those loops
// reads the clock every 64 candidates. The harness behind
// `extract-hostile` (hostile_e2e.go, e2e builds only) measures all this.
//
// The public suffix list in the snapshot is parsed by this package's own parser
// (psl.go) because golang.org/x/net/publicsuffix compiles in a fixed copy of its
// own and cannot load the snapshot's.
package extract
