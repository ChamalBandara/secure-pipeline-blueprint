package main

import rego.v1

# Deny mutable :latest or untagged base images.
deny contains msg if {
	some i
	input[i].Cmd == "from"
	image := input[i].Value[0]
	endswith(image, ":latest")
	msg := sprintf("DK001: Base image '%s' must not use mutable ':latest' tag.", [image])
}

deny contains msg if {
	some i
	input[i].Cmd == "from"
	image := input[i].Value[0]
	not contains(image, ":")
	not contains(image, "@sha256:")
	msg := sprintf("DK002: Base image '%s' must pin an explicit version tag or digest.", [image])
}

# Require a non-root USER instruction.
has_non_root_user if {
	some i
	input[i].Cmd == "user"
	user := lower(input[i].Value[0])
	user != "root"
	user != "0"
	not startswith(user, "0:")
}

deny contains msg if {
	not has_non_root_user
	msg := "DK003: Dockerfile must define a non-root USER instruction."
}

# Require a HEALTHCHECK instruction.
has_healthcheck if {
	some i
	input[i].Cmd == "healthcheck"
}

deny contains msg if {
	not has_healthcheck
	msg := "DK004: Dockerfile should include a HEALTHCHECK instruction."
}

# Deny unsafe curl-pipe-shell patterns in RUN commands.
deny contains msg if {
	some i
	input[i].Cmd == "run"
	cmd := lower(concat(" ", input[i].Value))
	contains(cmd, "curl")
	contains(cmd, "|")
	contains(cmd, "sh")
	msg := "DK005: Avoid piping remote scripts directly into a shell in RUN instructions."
}
