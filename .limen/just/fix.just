# DO NOT EDIT MANUALLY.
# This file provides shared tasks common to all projects and managed by limen.
# Project recipes live in the root .justfile, below the shared-baseline import.

set working-directory := '../..'

# Silence just's per-line command echo; recipes announce themselves via _banner.
set quiet

# Shared private _banner recipe (see lib.just).
import 'lib.just'

default: limen just yaml

# Repairs what `just do lint limen` reports. Same LIMEN_BIN override as
# lint.just.
limen: (_banner "fix" "limen")
    ${LIMEN_BIN:-limen} fix .

# Repair what `just do lint github` reports — plans first, applies on consent
# (pass -yes for unattended use, -org <name> for the organization). Never in
# the default set, same reasoning as the lint twin.
github *args: (_banner "fix" "github")
    ${LIMEN_BIN:-limen} github fix {{ args }}

just: (_banner "fix" "just")
    #!/usr/bin/env bash
    set -euo pipefail
    # Same enumeration and pathspecs as `lint just`, through a file likewise.
    list=$(mktemp "${TMPDIR:-/tmp}/fix-just.XXXXXX")
    trap 'rm -f "$list"' EXIT
    git ls-files -z --cached --others --exclude-standard \
        'justfile' '**/justfile' 'Justfile' '**/Justfile' '.justfile' '**/.justfile' '*.just' > "$list"
    while IFS= read -r -d '' f; do
        [ -f "$f" ] || continue
        just --fmt --justfile "$f"
    done < "$list"

yaml: (_banner "fix" "yaml") (_go-tool "yamlfmt" "github.com/forkcloser/yamlfmt/cmd/yamlfmt")
    "$LIMEN_BUILD/tools/yamlfmt" -conf .limen/.yamlfmt

# Go fixers live in their own submodule: `just do fix go` runs them all,
# `just do fix go <recipe>` (e.g. `just do fix go mod`) runs one.
mod go 'fix-go.just'
mod rust 'fix-rust.just'
mod homebrew 'fix-homebrew.just'
