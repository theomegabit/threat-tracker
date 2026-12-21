package extract

import "strings"

// commonWords are ordinary English words that are also the names of threat
// actors in the reference data (reviewed against the single-word names of the
// bundled snapshot). A single-word name from this list matches only with the
// exact capitalisation of the reference data (Title case, or ALL CAPS of four
// letters or more).
var commonWords = wordSet(`silence inception equation dragonfly patchwork armageddon axiom buckeye cicada
cleaver eldorado elfin leviathan longhorn machete nitro sauron scimitar slingshot strider chimera scarab
pickaxe amoeba vermin slingshot`)

// tooCommonWords are so ordinary that only the ALL CAPS spelling of the
// reference data (MERCURY, ZINC, LEAD, ...) is ever matched, and only in ALL
// CAPS text. Their Title-case and lower-case spellings are dropped.
var tooCommonWords = wordSet(`mercury zinc lead copper nickel silicon oxygen helium sodium boron krypton
platinum cobalt chromium mask play snake karma popeye superman frankenstein thor tick polaris pioneer
cardinal mirage watchdog reaper trident gorilla butterfly monsoon moonlight siesta mantis bitter wildcard
ups gop sea tsb basin dune castle summit rattlesnake whitefly`)

func wordSet(s string) map[string]bool {
	m := map[string]bool{}
	for _, w := range strings.Fields(s) {
		m[w] = true
	}
	return m
}

func init() {
	// Words that are too common to match in Title case are still words.
	for w := range tooCommonWords {
		commonWords[w] = true
	}
}

// plainWords are everyday English words (and the words security reports use all
// the time) that must not become a threat actor's name unnoticed. They are
// checked, together with commonWords, against every alias a new snapshot adds
// (the review report of cmd/gen-refdata, see review.go).
var plainWords = wordSet(`article report attack attacks attacker attackers malware ransomware virus trojan worm
backdoor exploit exploits vulnerability vulnerabilities patch update advisory alert warning security threat threats
actor actors group groups team campaign campaigns operation operations activity activities cluster set unit
system systems network networks server servers client clients user users account accounts password passwords
file files folder data database information intelligence analysis analyst research researcher researchers
company companies organization organisations organizations government governments agency agencies country
countries state states nation national international global public private press news blog post posts page
pages site sites web website websites domain domains address addresses email emails message messages mail
phishing campaign link links download downloads upload service services software hardware device devices
application applications program programs code script scripts command commands tool tools technique techniques
tactic tactics procedure procedures indicator indicators compromise compromised infection infections
this that these those with from into over under between about after before during against through
which where when what while because their there have has had been being were was are will would could should
also other another such only more most many much some any each every both either neither than then
first second third last next new old high low large small long short early late recent current previous
the and for not you all can her his its our out one two three four five six seven eight nine ten
good bad best worst main major minor general common special specific different similar various several`)

// vendorWords are the names of common vendors and products and the words of
// advisory titles ("Microsoft Exchange", "Patch Tuesday", "CVE-2026-1 Advisory").
// A new threat actor name that holds one is flagged in the review report of
// cmd/gen-refdata: real groups are sometimes named for a product, but a phrase
// like these in an alias would attribute every advisory that mentions the
// product to that actor, so a person decides.
var vendorWords = wordSet(`microsoft windows exchange office outlook sharepoint azure teams defender edge
apple macos ios safari android google chrome chromium gmail firefox mozilla thunderbird
cisco juniper fortinet fortigate fortios sophos ivanti citrix netscaler vmware esxi vcenter oracle weblogic java sap salesforce
adobe acrobat reader flash atlassian confluence jira gitlab github docker kubernetes jenkins
linux ubuntu debian redhat centos apache nginx openssl openssh log4j tomcat wordpress drupal joomla
mysql postgres postgresql mongodb redis zimbra roundcube barracuda checkpoint paloalto sonicwall
cve cvss nvd cisa mitre advisory advisories bulletin tuesday patch hotfix zeroday update updates security`)
