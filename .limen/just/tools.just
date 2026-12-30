# DO NOT EDIT MANUALLY.
# This file provides shared tasks common to all projects and managed by limen.
# Project recipes live in the root .justfile, below the shared-baseline import.

set working-directory := '../..'

# Silence just's per-line command echo; recipes announce themselves via _banner.
set quiet

# Shared private _banner recipe, go_tool_build and hermetic_api (see lib.just).
import 'lib.just'

# --- Project tooling (see book/tooling.md). A tool is one of two kinds, told
#     apart by its first path element: a Go package path, a `tool` directive
#     of .limen/tools/go.mod built by the pinned go, starts with a host and so
#     carries a dot (golang.org/x/tools/cmd/deadcode); anything else is a tool
#     of the manifest, hermetic's (forkcloser/hermetic). ---
#
# For a tool of the manifest each recipe is one hermetic command, on the
# project's own manifest (.hermetic/hermetic.toml). hermetic resolves every
# platform's file and holds it to its evidence before it writes the manifest
# and the lock, and writes neither when anything fails: there is no copy to
# try a pin on, nothing to refresh afterwards, and no install to prove it.
# What hermetic must be told to take a tool (whom its evidence is from, a
# protection it gives up and why, a platform it is not for) is passed through
# after the recipe's own arguments, in hermetic's words:
#   just do tools add casey/just 1.59.0 --opt-out authenticity="no signature"
#
# The tools of limen's baseline (.limen/hermetic.toml, which the manifest
# includes) are not the project's to move: they move with the limen pin. A
# project that needs one at another version adds its own entry, which says
# `overrides`.

# The tools and artifacts of the project's own manifest, by name.
own_tools := '''
    own_tools() {
        awk '/^\[(tools|artifacts)\.[A-Za-z0-9_-]+\]$/ { name = $0; sub(/^\[(tools|artifacts)\./, "", name); sub(/\]$/, "", name); print name }' .hermetic/hermetic.toml
    }
    is_own() { own_tools | grep -qxF -- "$1"; }
'''

# Add a new tool at its latest version or at one given, e.g. `just do tools add junegunn/fzf`.
[positional-arguments]
add pkg version="" *decisions: (_banner "tools" "add")
    #!/usr/bin/env bash
    set -euo pipefail
    pkg="$1"; version="${2:-}"
    shift; [ $# -eq 0 ] || shift
    # Regex-escape the name: slugs and package paths carry dots, and an
    # unescaped '.' would match a sibling (`foo/li.r` vs `foo/liar`). ']' and
    # '\' are absent from both and trip BSD sed.
    esc=$(printf '%s' "$pkg" | sed 's/[.^$*+?()[{}|]/\\&/g')
    first=$pkg; first=${first%%/*}
    if [[ $first == *.* ]]; then
        if grep -qE "^(tool[[:space:]]+)?[[:space:]]*${esc}([[:space:]]|$)" .limen/tools/go.mod 2>/dev/null; then
            echo "${pkg} is already a tool directive in .limen/tools/go.mod — use 'just do tools update <command>' or 'just do tools set ${pkg} <version>'." >&2
            exit 1
        fi
        go -C .limen/tools get -tool "${pkg}@${version:-latest}"   # the directive
        go -C .limen/tools mod tidy
        {{ go_tool_build }} "$pkg"           # REAL build: a bad pin fails here, not at first use
        exit 0
    fi
    # A repository of GitHub (owner/repo), or the https address of one
    # platform's file. hermetic names the entry, says whom its evidence is
    # from, and refuses with the flag to pass when a decision is the caller's.
    if [[ $pkg == https://* ]]; then
        {{ hermetic_api }} add "$pkg" ${version:+--version "$version"} "$@"
    else
        {{ hermetic_api }} add "${pkg}${version:+@$version}" "$@"
    fi

# Set an existing tool to an exact version, e.g. `just do tools set goreleaser 2.0.0`: a tool of the manifest by its name there, a Go tool by its package path.
[positional-arguments]
set pkg version *decisions: (_banner "tools" "set")
    #!/usr/bin/env bash
    set -euo pipefail
    pkg="$1"; version="$2"
    shift 2
    # See `add` for the escaping.
    esc=$(printf '%s' "$pkg" | sed 's/[.^$*+?()[{}|]/\\&/g')
    first=$pkg; first=${first%%/*}
    if [[ $first == *.* ]]; then
        # An isolated module (.limen/tools/<name>/go.mod, see _go-tool in lib.just)
        # holds the directive for the tool that builds as <name>.
        name=${pkg##*/}
        if [[ $name =~ ^v[0-9]+$ ]]; then name=${pkg%/*}; name=${name##*/}; fi
        if grep -qE "^(tool[[:space:]]+)?[[:space:]]*${esc}([[:space:]]|$)" ".limen/tools/${name}/go.mod" 2>/dev/null; then
            go -C ".limen/tools/${name}" get -tool "${pkg}@${version}"   # moves the pin
            go -C ".limen/tools/${name}" mod tidy
            mkdir -p "$LIMEN_BUILD/tools" && GOOS='' GOARCH='' CGO_ENABLED=0 go -C ".limen/tools/${name}" build -o "$LIMEN_BUILD/tools/" "$pkg"
            exit 0
        fi
        if ! grep -qE "^(tool[[:space:]]+)?[[:space:]]*${esc}([[:space:]]|$)" .limen/tools/go.mod 2>/dev/null; then
            echo "${pkg} is not a tool directive in .limen/tools/go.mod — add it with 'just do tools add ${pkg}'." >&2
            exit 1
        fi
        go -C .limen/tools get -tool "${pkg}@${version}"   # moves the pin
        go -C .limen/tools mod tidy
        {{ go_tool_build }} "$pkg"                   # REAL build: a bad pin fails here, not at first use
        exit 0
    fi
    {{ own_tools }}
    if ! is_own "$pkg"; then
        echo "${pkg} is not a tool of .hermetic/hermetic.toml: add it with 'just do tools add <owner>/<repository> ${version}' (a tool of limen's baseline moves with limen; an entry of the project's that says overrides takes its place)." >&2
        exit 1
    fi
    # Naming the version takes it, the cooldown said and not asked; an
    # earlier one needs --allow-downgrade, passed through.
    {{ hermetic_api }} update "$@" "${pkg}@${version}"

# Takes the tool's NAME (`just`, `limen`, `deadcode`): a tool of the manifest
# by its name there, a tool directive by the command it builds as. With no
# argument every tool of the project's moves: each tool of its own manifest to
# the latest version past the cooldown (`hermetic update`, which says which
# later one waits, and from when), then each directive at its latest — one
# `go get` for all of them, so the module graph is solved once — and every
# directive is rebuilt. Renovate does this
# one tool at a time; the no-argument form is for moving everything by hand
# and reading one diff. (The blank line below keeps this paragraph out of
# `just --list`; only the line right above the recipe is its doc.)

# Update one tool to its latest version (`just do tools update golangci-lint`), or every tool with no argument.
[positional-arguments]
update command="": (_banner "tools" "update")
    #!/usr/bin/env bash
    set -euo pipefail
    command="${1:-}"
    # Every directive in .limen/tools/go.mod: a `tool` line and a `tool (…)` block are
    # both walked; a `//` comment line inside the block is not a directive.
    # (A read loop, not mapfile: macOS ships bash 3. A capture and a
    # here-string, never a process substitution: see lint.just's `just`.)
    directives=$(awk '
        /^tool[[:blank:]]*\(/ { block = 1; next }
        block && /^\)/ { block = 0; next }
        /^tool[[:blank:]]/ { print $2 }
        block && NF && $1 !~ /^\/\// { print $1 }
    ' .limen/tools/go.mod 2>/dev/null || true)
    pkgs=()
    while IFS= read -r p; do
        [ -n "$p" ] || continue
        pkgs+=("$p")
    done <<< "$directives"
    # A directive builds as its last path element, except that go strips a /vN
    # major suffix (a directive ending in /v2 builds as the element before it —
    # see _go-tool).
    name_of() { local n=${1##*/}; if [[ $n =~ ^v[0-9]+$ ]]; then n=${1%/*}; n=${n##*/}; fi; printf '%s' "$n"; }
    # The isolated modules, .limen/tools/<name>/go.mod (see _go-tool in lib.just):
    # one directive each, moved and rebuilt in their own module.
    isolated_update() {
        local dir=$1 p
        p=$(awk '/^tool[[:blank:]]/ { print $2; exit }' "$dir/go.mod")
        [ -n "$p" ] || return 0
        go -C "$dir" get -tool "${p}@latest"
        go -C "$dir" mod tidy
        mkdir -p "$LIMEN_BUILD/tools" && GOOS='' GOARCH='' CGO_ENABLED=0 go -C "$dir" build -o "$LIMEN_BUILD/tools/" "$p"
    }
    {{ own_tools }}
    if [ -z "$command" ]; then
        # The project's own tools, named: a bare `hermetic update` would move
        # the baseline's as well, which are limen's.
        own=()
        while IFS= read -r t; do
            [ -n "$t" ] || continue
            own+=("$t")
        done <<< "$(own_tools)"
        [ ${#own[@]} -eq 0 ] || {{ hermetic_api }} update "${own[@]}"
        if [ ${#pkgs[@]} -gt 0 ]; then
            go -C .limen/tools get -tool "${pkgs[@]/%/@latest}"   # one solve for all of them
            go -C .limen/tools mod tidy
            {{ go_tool_build }} "${pkgs[@]}"              # REAL build of every directive
        fi
        for m in .limen/tools/*/go.mod; do
            [ -f "$m" ] && isolated_update "${m%/go.mod}"
        done
        exit 0
    fi
    if [ -f ".limen/tools/${command}/go.mod" ]; then
        isolated_update ".limen/tools/${command}"
        exit 0
    fi
    # ${pkgs[@]+…}: under set -u, bash 3 treats an empty array as unset.
    for p in ${pkgs[@]+"${pkgs[@]}"}; do
        if [ "$(name_of "$p")" = "$command" ]; then
            go -C .limen/tools get -tool "${p}@latest"   # bump .limen/tools/go.mod to the latest release
            go -C .limen/tools mod tidy
            {{ go_tool_build }} "$p"              # REAL build: a bad pin fails here, not at first use
            exit 0
        fi
    done
    if ! is_own "$command"; then
        echo "${command} is not a tool of .hermetic/hermetic.toml: a tool of limen's baseline moves with limen; an entry of the project's that says overrides takes its place ('just do tools add <owner>/<repository>')." >&2
        exit 1
    fi
    {{ hermetic_api }} update "$command"

# Remove a tool entirely, e.g. `just do tools remove fzf`: a tool of the manifest by its name there, a Go tool by its package path.
[positional-arguments]
remove pkg: (_banner "tools" "remove")
    #!/usr/bin/env bash
    set -euo pipefail
    pkg="$1"
    # See `add` for the escaping.
    esc=$(printf '%s' "$pkg" | sed 's/[.^$*+?()[{}|]/\\&/g')
    first=$pkg; first=${first%%/*}
    if [[ $first == *.* ]]; then
        # The built binary, named as go names it: last element, /vN stripped.
        name=${pkg##*/}
        if [[ $name =~ ^v[0-9]+$ ]]; then name=${pkg%/*}; name=${name##*/}; fi
        # An isolated module (.limen/tools/<name>/go.mod) is the tool's alone: it
        # goes as a whole, go.sum included.
        if grep -qE "^(tool[[:space:]]+)?[[:space:]]*${esc}([[:space:]]|$)" ".limen/tools/${name}/go.mod" 2>/dev/null; then
            rm -rf ".limen/tools/${name}" "$LIMEN_BUILD/tools/${name}" "$LIMEN_BUILD/tools/${name}.exe"
            exit 0
        fi
        if ! grep -qE "^(tool[[:space:]]+)?[[:space:]]*${esc}([[:space:]]|$)" .limen/tools/go.mod 2>/dev/null; then
            echo "${pkg} is not a tool directive in .limen/tools/go.mod — nothing to remove." >&2
            exit 1
        fi
        go -C .limen/tools get -tool "${pkg}@none"   # drops the directive
        go -C .limen/tools mod tidy                     # and the requirements only it needed
        rm -f "$LIMEN_BUILD/tools/${name}" "$LIMEN_BUILD/tools/${name}.exe"
        exit 0
    fi
    {{ own_tools }}
    if ! is_own "$pkg"; then
        echo "${pkg} is not a tool of .hermetic/hermetic.toml: nothing to remove (a tool of limen's baseline is not the project's to remove)." >&2
        exit 1
    fi
    # The entry and its lines of the lock go; the store is every checkout's,
    # and keeps the file for whoever else pins it (`hermetic store prune`).
    hermetic remove "$pkg"
