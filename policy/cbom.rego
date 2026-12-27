# Assesses a CycloneDX 1.6 CBOM against the rule sets in /rulesets (YAML, loaded as data).
#
# Input:  input = the merged CBOM
# Output: data.cbom.result.findings = one finding per cryptographic asset:
#         {bom_ref, ruleset, rule, key, level, outcome, reason}
#
# Every adapter sets the domain in property "cbom:domain" (tls, ssh, terraform, code).
# The domain decides which rule set applies. If no rule matches an asset,
# the level is "unknown" and the outcome "review" (assess by hand).

package cbom

import rego.v1

tls := data["ncsc-tls-2026-12"]

ssh := data["ssh-audit"]

aws := data["aws-pq"]

code := data["code-basis"]

outcome_of := {
	"good": "pass",
	"sufficient": "pass",
	"phase_out": "warn",
	"insufficient": "fail",
	"unknown": "review",
}

# Higher is worse (worst_wins).
rank := {"good": 1, "sufficient": 2, "unknown": 3, "phase_out": 4, "insufficient": 5}

worst(levels) := lvl if {
	m := max({rank[l] | some l in levels})
	some lvl, r in rank
	r == m
}

props(c) := {p.name: p.value | some p in object.get(c, "properties", [])}

assets contains c if {
	some c in input.components
	c.type == "cryptographic-asset"
}

# ---------------------------------------------------------------------------
# Outcome per asset
# ---------------------------------------------------------------------------

findings contains f if {
	some c in assets
	r := with_override(judge(c))
	f := {
		"bom_ref": c["bom-ref"],
		"name": c.name,
		"domain": props(c)["cbom:domain"],
		"ruleset": r.ruleset,
		"rule": r.rule,
		"key": r.key,
		"level": r.level,
		"outcome": outcome_of[r.level],
		"reason": r.reason,
	}
}

# Assets that no judge rule matches: explicitly "review".
findings contains f if {
	some c in assets
	not has_judgement(c)
	f := {
		"bom_ref": c["bom-ref"],
		"name": c.name,
		"domain": object.get(props(c), "cbom:domain", "unknown"),
		"ruleset": "-",
		"rule": "-",
		"key": c.name,
		"level": "unknown",
		"outcome": "review",
		"reason": "No matching rule: assess by hand",
	}
}

has_judgement(c) if judge(c)

# Own rules under `overrides` in a ruleset (a list of rule, key, level, reason) win from the standard.
# ssh-audit has its own map of overrides, see below.
override_for(r) := o if {
	os := data[r.ruleset].overrides
	is_array(os)
	matching := [x | some x in os; x.rule == r.rule; x.key == r.key]
	count(matching) > 0
	o := matching[0]
}

with_override(r) := object.union(r, {"level": o.level, "reason": sprintf("Own rule: %s", [object.get(o, "reason", r.reason)])}) if {
	o := override_for(r)
}

with_override(r) := r if not override_for(r)

level_or_unknown(m, k) := object.get(m, k, "unknown")

# ---------------------------------------------------------------------------
# TLS (NCSC 2026-12)
# ---------------------------------------------------------------------------

tls_role(c) := props(c)["cbom:role"] if props(c)["cbom:domain"] == "tls"

# Some versions are only acceptable next to TLS 1.3 on the same endpoint (NCSC: TLS 1.2).
only_without_tls13(c) := lvl if {
	lvl := tls.rules.protocol_versions.without_tls13[c.cryptoProperties.protocolProperties.version]
	not props(c)["cbom:target"] in tls13_targets
}

tls13_targets contains t if {
	some c in assets
	tls_role(c) == "protocol"
	c.cryptoProperties.protocolProperties.version == "1.3"
	t := props(c)["cbom:target"]
}

judge(c) := r if {
	tls_role(c) == "protocol"
	lvl := only_without_tls13(c)
	what := sprintf("TLS %s without TLS 1.3", [c.cryptoProperties.protocolProperties.version])
	r := {"ruleset": tls.metadata.id, "rule": "protocol_versions", "key": what, "level": lvl, "reason": what}
}

judge(c) := r if {
	tls_role(c) == "protocol"
	not only_without_tls13(c)
	v := c.cryptoProperties.protocolProperties.version
	lvl := level_or_unknown(tls.rules.protocol_versions.map, v)
	r := {"ruleset": tls.metadata.id, "rule": "protocol_versions", "key": sprintf("TLS %s", [v]), "level": lvl, "reason": sprintf("TLS %s", [v])}
}

judge(c) := r if {
	tls_role(c) == "key-exchange"
	lvl := level_or_unknown(tls.rules.key_exchange.map, c.name)
	r := {"ruleset": tls.metadata.id, "rule": "key_exchange", "key": c.name, "level": lvl, "reason": sprintf("Key exchange %s", [c.name])}
}

# Groups: hybrid KEMs are in key_exchange, curves in curves, ffdhe in ffdhe_groups.
judge(c) := r if {
	tls_role(c) == "group"
	lvl := tls.rules.key_exchange.map[c.name]
	r := {"ruleset": tls.metadata.id, "rule": "key_exchange", "key": c.name, "level": lvl, "reason": sprintf("Group %s", [c.name])}
}

judge(c) := r if {
	tls_role(c) == "group"
	not tls.rules.key_exchange.map[c.name]
	curve := c.cryptoProperties.algorithmProperties.curve
	lvl := object.get(tls.rules.curves.map, curve, tls.rules.curves["default"])
	r := {"ruleset": tls.metadata.id, "rule": "curves", "key": curve, "level": lvl, "reason": sprintf("Curve %s", [curve])}
}

judge(c) := r if {
	tls_role(c) == "group"
	not tls.rules.key_exchange.map[c.name]
	not c.cryptoProperties.algorithmProperties.curve
	lvl := object.get(tls.rules.ffdhe_groups.map, c.name, tls.rules.ffdhe_groups["default"])
	r := {"ruleset": tls.metadata.id, "rule": "ffdhe_groups", "key": c.name, "level": lvl, "reason": sprintf("DH group %s", [c.name])}
}

judge(c) := r if {
	tls_role(c) == "authentication"
	lvl := level_or_unknown(tls.rules.authentication.map, c.name)
	r := {"ruleset": tls.metadata.id, "rule": "authentication", "key": c.name, "level": lvl, "reason": sprintf("Authentication %s", [c.name])}
}

judge(c) := r if {
	tls_role(c) == "encryption"
	lvl := level_or_unknown(tls.rules.bulk_cipher.map, c.name)
	r := {"ruleset": tls.metadata.id, "rule": "bulk_cipher", "key": c.name, "level": lvl, "reason": sprintf("Encryption %s", [c.name])}
}

judge(c) := r if {
	tls_role(c) == "mac"
	lvl := level_or_unknown(tls.rules.tls12_mac.map, c.name)
	r := {"ruleset": tls.metadata.id, "rule": "tls12_mac", "key": c.name, "level": lvl, "reason": sprintf("MAC %s", [c.name])}
}

judge(c) := r if {
	tls_role(c) == "hash"
	lvl := level_or_unknown(tls.rules.hash.map, c.name)
	r := {"ruleset": tls.metadata.id, "rule": "hash", "key": c.name, "level": lvl, "reason": sprintf("Hash %s (certificate signature)", [c.name])}
}

judge(c) := r if {
	tls_role(c) == "certificate-key"
	size := to_number(props(c)["cbom:keySize"])
	lvl := rsa_level(tls.rules.rsa_key_size.ranges, size)
	r := {"ruleset": tls.metadata.id, "rule": "rsa_key_size", "key": c.name, "level": lvl, "reason": sprintf("Certificate key RSA %v bits", [size])}
}

rsa_level(ranges, size) := lvl if {
	lvls := [rg.level |
		some rg in ranges
		size >= object.get(rg, "min", 0)
		size <= object.get(rg, "max", 1000000)
	]
	count(lvls) > 0
	lvl := lvls[0]
}

# TLS settings the adapter recorded as "cbom:option:<name>" = on/off on a protocol.
option_findings contains f if {
	some c in assets
	tls_role(c) == "protocol"
	some name, value in props(c)
	startswith(name, "cbom:option:")
	option := trim_prefix(name, "cbom:option:")
	r := with_override({
		"ruleset": tls.metadata.id,
		"rule": "options",
		"key": sprintf("%s %s", [option, value]),
		"level": level_or_unknown(object.get(tls.rules.options, option, {}), value),
		"reason": sprintf("%s is %s", [option, value]),
	})
	f := object.union(r, {"bom_ref": c["bom-ref"], "option": option, "value": value, "outcome": outcome_of[r.level]})
}

# Cipher suites: TLS 1.3 from the explicit list, TLS 1.2 derived from its parts (worst_wins).
suite_findings contains f if {
	some c in assets
	tls_role(c) == "protocol"
	v := c.cryptoProperties.protocolProperties.version
	some s in object.get(c.cryptoProperties.protocolProperties, "cipherSuites", [])
	f := suite_judge(c, v, s)
}

suite_judge(c, "1.3", s) := f if {
	lvl := object.get(tls.rules.tls13_cipher_suites.map, s.name, tls.rules.tls13_cipher_suites["default"])
	f := {"bom_ref": c["bom-ref"], "suite": s.name, "level": lvl, "outcome": outcome_of[lvl], "reason": "TLS 1.3 suite"}
}

suite_judge(c, v, s) := f if {
	v != "1.3"
	parts := [{"name": a.name, "level": finding_level(ref)} |
		some ref in object.get(s, "algorithms", [])
		some a in assets
		a["bom-ref"] == ref
	]
	lvl := worst({p.level | some p in parts})
	weak := [sprintf("%s (%s)", [p.name, p.level]) | some p in parts; p.level == lvl]
	f := {"bom_ref": c["bom-ref"], "suite": s.name, "level": lvl, "outcome": outcome_of[lvl], "reason": concat(", ", weak)}
}

finding_level(ref) := lvl if {
	some f in findings
	f.bom_ref == ref
	lvl := f.level
}

# ---------------------------------------------------------------------------
# SSH (verdict of ssh-audit)
# ---------------------------------------------------------------------------

judge(c) := r if {
	props(c)["cbom:domain"] == "ssh"
	o := ssh.overrides[c.name]
	r := {"ruleset": ssh.metadata.id, "rule": "overrides", "key": c.name, "level": o.level, "reason": o.reason}
}

judge(c) := r if {
	props(c)["cbom:domain"] == "ssh"
	not ssh.overrides[c.name]
	v := props(c)["cbom:verdict"]
	lvl := ssh.verdict[v]
	r := {"ruleset": ssh.metadata.id, "rule": "verdict", "key": c.name, "level": lvl, "reason": object.get(props(c), "cbom:verdictReason", "ssh-audit: no remarks")}
}

# ---------------------------------------------------------------------------
# Terraform: AWS load balancer ssl_policy
# ---------------------------------------------------------------------------

aws_matches(policy) := [p |
	some p in aws.patterns
	aws_match(p, policy)
]

aws_match(p, policy) if contains(policy, p.contains)

aws_match(p, policy) if startswith(policy, p.prefix)

judge(c) := r if {
	props(c)["cbom:domain"] == "terraform"
	policy := props(c)["cbom:awsSslPolicy"]
	ms := aws_matches(policy)
	count(ms) > 0
	m := ms[0]
	r := {"ruleset": aws.metadata.id, "rule": "patterns", "key": policy, "level": m.level, "reason": m.reason}
}

judge(c) := r if {
	props(c)["cbom:domain"] == "terraform"
	policy := props(c)["cbom:awsSslPolicy"]
	count(aws_matches(policy)) == 0
	r := {"ruleset": aws.metadata.id, "rule": "default_level", "key": policy, "level": aws.default_level, "reason": "Unknown policy"}
}

# ---------------------------------------------------------------------------
# Code (draft rule set code-basis)
# ---------------------------------------------------------------------------

code_parts(c) := array.concat(array.concat(code_fam(c), code_mode(c)), code_rsa(c))

code_fam(c) := [x |
	fam := props(c)["cbom:family"]
	lvl := code.families[fam]
	x := {"what": fam, "level": lvl}
]

code_mode(c) := [x |
	mode := props(c)["cbom:mode"]
	lvl := code.modes[mode]
	x := {"what": sprintf("mode %s", [mode]), "level": lvl}
]

# RSA and classic Diffie-Hellman have the same size limits.
code_rsa(c) := [x |
	fam := props(c)["cbom:family"]
	fam in {"RSA", "DH"}
	size := props(c)["cbom:keySize"]
	x := {"what": sprintf("%s %s bits", [fam, size]), "level": rsa_level(code.rsa_key_size, to_number(size))}
]

judge(c) := r if {
	props(c)["cbom:domain"] == "code"
	c.cryptoProperties.assetType == "protocol"
	v := object.get(c.cryptoProperties.protocolProperties, "version", "")
	lvl := level_or_unknown(tls.rules.protocol_versions.map, v)
	r := {"ruleset": tls.metadata.id, "rule": "protocol_versions", "key": sprintf("TLS %s", [v]), "level": lvl, "reason": sprintf("TLS %s in code", [v])}
}

judge(c) := r if {
	props(c)["cbom:domain"] == "code"
	c.cryptoProperties.assetType != "protocol"
	parts := code_parts(c)
	count(parts) > 0
	lvl := worst({p.level | some p in parts})
	r := {
		"ruleset": code.metadata.id,
		"rule": "families/modes",
		"key": props(c)["cbom:family"],
		"level": lvl,
		"reason": concat(", ", [sprintf("%s: %s", [p.what, p.level]) | some p in parts]),
	}
}

# ---------------------------------------------------------------------------
# Final result
# ---------------------------------------------------------------------------

result := {
	"findings": findings,
	"suites": suite_findings,
	"options": option_findings,
	"rulesets": {
		"ncsc-tls-2026-12": tls.metadata,
		"ssh-audit": ssh.metadata,
		"aws-pq": aws.metadata,
		"code-basis": code.metadata,
	},
}
