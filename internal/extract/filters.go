package extract

import (
	"net/netip"
	"strings"
)

// Address ranges that are never indicators. They follow the egress proxy's
// deny list (design §4.6, deploy/smokescreen/ttproxy): private, loopback,
// link-local, CGNAT, multicast, reserved, documentation and benchmark ranges,
// and the IANA special-purpose IPv6 blocks. The proxy refuses to connect to
// them; here they are dropped because an address that is not routable on the
// internet cannot identify an attacker.
var nonPublic = mustPrefixes(
	"0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16", "172.16.0.0/12",
	"192.0.0.0/24", "192.0.2.0/24", "192.88.99.0/24", "192.168.0.0/16", "198.18.0.0/15",
	"198.51.100.0/24", "203.0.113.0/24", "224.0.0.0/4", "240.0.0.0/4", "255.255.255.255/32",
	// IPv6: everything outside 2000::/3 is dropped by publicIP; these are the
	// special-purpose blocks inside it.
	"2001::/23", "2001:db8::/32", "2002::/16", "3fff::/20", "5f00::/16",
)

func mustPrefixes(l ...string) []netip.Prefix {
	out := make([]netip.Prefix, len(l))
	for i, s := range l {
		out[i] = netip.MustParsePrefix(s)
	}
	return out
}

var globalV6 = netip.MustParsePrefix("2000::/3")

// publicIP reports whether a is a globally routable unicast address.
func publicIP(a netip.Addr) bool {
	a = a.Unmap()
	if !a.IsValid() || a.Zone() != "" || a.IsUnspecified() || a.IsLoopback() || a.IsMulticast() ||
		a.IsLinkLocalUnicast() || a.IsPrivate() {
		return false
	}
	if a.Is6() && !globalV6.Contains(a) {
		return false
	}
	for _, p := range nonPublic {
		if p.Contains(a) {
			return false
		}
	}
	return true
}

// Domain classes.
type hostClass int

const (
	hostNormal  hostClass = iota
	hostBenign            // never an indicator: the domain, its subdomains, URLs and emails on it are dropped
	hostHosting           // widely used services (code hosting, file sharing, shorteners, free mail):
	// the domain itself is dropped; URLs and emails on it are kept
)

// benignDomains are well-known sites that reports link to for reference. A
// domain, its subdomains, URLs on them and emails at them are not indicators.
// The list is documented in the package notes and can be extended in the
// configuration file (extraction.benign_domains).
var benignDomains = wordSet(`microsoft.com windows.com windowsupdate.com live.com office.com office365.com
microsoftonline.com msn.com bing.com azure.com visualstudio.com nuget.org google.com googleapis.com
gstatic.com youtube.com apple.com icloud.com adobe.com amazon.com mozilla.org mozilla.com wikipedia.org
w3.org schema.org ietf.org rfc-editor.org iana.org icann.org example.com example.org example.net
example.edu mitre.org cve.org nist.gov cisa.gov us-cert.gov ic3.gov fbi.gov nsa.gov dhs.gov ncsc.gov.uk
cyber.gov.au cert.org first.org twitter.com x.com linkedin.com facebook.com instagram.com reddit.com
virustotal.com crowdstrike.com mandiant.com paloaltonetworks.com fireeye.com kaspersky.com securelist.com
trendmicro.com symantec.com broadcom.com sophos.com eset.com welivesecurity.com talosintelligence.com
cisco.com fortinet.com checkpoint.com proofpoint.com recordedfuture.com secureworks.com malwarebytes.com
mcafee.com trellix.com bleepingcomputer.com thehackernews.com krebsonsecurity.com therecord.media
cloudflare.com digicert.com letsencrypt.org asp.net python.org apache.org nodejs.org oracle.com
java.com ubuntu.com debian.org redhat.com vmware.com ivanti.com citrix.com sonicwall.com atlassian.com
zerodayinitiative.com exploit-db.com packetstormsecurity.com attack.mitre.org`)

// hostingDomains are services attackers and defenders both use: the bare domain
// says nothing (so it is dropped), but a URL on them can be the indicator.
var hostingDomains = wordSet(`github.com githubusercontent.com gitlab.com bitbucket.org pastebin.com paste.ee
hastebin.com dropbox.com dl.dropboxusercontent.com mega.nz mega.io mediafire.com wetransfer.com we.tl
drive.google.com docs.google.com storage.googleapis.com sites.google.com onedrive.live.com 1drv.ms
sharepoint.com bit.ly tinyurl.com t.co goo.gl is.gd cutt.ly discord.com discordapp.com cdn.discordapp.com
telegram.org t.me transfer.sh amazonaws.com blob.core.windows.net gmail.com googlemail.com outlook.com
hotmail.com yahoo.com protonmail.com proton.me mail.com mail.ru yandex.ru yandex.com qq.com 163.com
tutanota.com tutanota.de tuta.io aol.com gmx.com gmx.net icloud.com cock.li airmail.cc keemail.me tfwno.gf onionmail.org mailfence.com`)

// classify returns the class of the host's most specific listed ancestor.
func classify(host string, extraBenign map[string]bool) hostClass {
	for h := host; h != ""; {
		switch {
		case extraBenign[h]:
			return hostBenign
		case hostingDomains[h]:
			return hostHosting
		case benignDomains[h]:
			return hostBenign
		}
		i := strings.IndexByte(h, '.')
		if i < 0 {
			break
		}
		h = h[i+1:]
	}
	return hostNormal
}

// fileLikeTLDs are top-level domains that are also common file extensions, so
// that "readme.md", "update.zip", "setup.sh" or "run.py" are file names far more
// often than domains. A two-label name with one of these endings is not
// reported as a domain unless it was defanged or is the host of a URL; with
// three or more labels it is a domain with lower confidence.
var fileLikeTLDs = wordSet(`zip mov md sh py pl so rs cc pm ai ps ml fs cl`)

// execExt are the extensions reported as file names: executables, libraries,
// scripts, shortcuts, installers and macro-enabled documents. ".com" is left out
// on purpose: "x.com" is a domain far more often than a DOS program.
var execExt = wordSet(`exe dll sys scr bat cmd ps1 psm1 vbs vbe js jse wsf wsh hta lnk msi msp jar apk
cpl ocx drv pif reg inf py pl rb sh bash zsh php asp aspx jsp jspx war elf so dylib ko dmg ipa docm xlsm
pptm xlam chm`)

// fileExtCollidesTLD marks the executable extensions that are also
// top-level domains: "evil.sh" is ambiguous, so its file-name confidence drops.
var fileExtCollidesTLD = wordSet(`sh py pl so`)

// frameworkJS are product names written like "Node.js"; they are not files.
var frameworkJS = wordSet(`node vue next react angular d3 three express ember backbone nuxt svelte alpine
chart moment lodash underscore socket meteor electron nest koa hapi mocha jest bun deno p5 chart`)

// PublicIP reports whether a is a globally routable unicast address: the test
// the extractor applies to every address it keeps, exported so the IOC Tracker
// can apply it again to what it is asked to track.
func PublicIP(a netip.Addr) bool { return publicIP(a) }
