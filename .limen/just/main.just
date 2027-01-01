# DO NOT EDIT MANUALLY.
# This file provides shared tasks common to all projects and managed by limen.
# The root .justfile is the project's own: a shim that imports this file and
# then carries the project's recipes — everything shared lives here, so the
# shim never has to change.

# The project may redefine the shared recipes below (info, or an explicit
# default) in its root .justfile: the later definition — the project's — wins.
set allow-duplicate-recipes
# Likewise for variables: a project's root .justfile may re-export any variable
# set here (notably a hermetic GO* default below) and the importing file wins —
# so an override is explicit and tracked in the .justfile, never an ambient env
# var leaking in.
set allow-duplicate-variables

# Project name, derived from the directory the root .justfile lives in.
project := file_name(justfile_directory())

# The recipes run sealed, by hermetic (forkcloser/hermetic). PATH is the
# project's tools, the programs of the host its manifest names, and the
# directories it adds; no variable of the caller passes but those the manifest
# asks for. So nothing here builds a PATH, looks for hermetic, plants a link
# or empties a variable that could tunnel through: the manifest says what the
# environment is (.hermetic/hermetic.toml, and limen's baseline it includes,
# .limen/hermetic.toml), and a stale lock stops the run before `just` starts.
#
# A `just` typed in a project that was allowed (`hermetic allow`, once per
# clone) is sealed by its link; anywhere else, CI included, it is
# `hermetic exec -- just …`. Run any other way a recipe would take whatever
# the machine has on PATH, which is refused before the first one: hermetic
# sets HERMETIC_PROJECT in every environment it builds.
export LIMEN_BUILD := if env('HERMETIC_PROJECT', '') == '' { error('these recipes run sealed: `hermetic exec -- just …`, or `hermetic allow` once in this clone, then `just …`') } else { replace(justfile_directory(), '\', '/') / '.build' }

# The Go the manifest pins, never one `go` fetches for a go.mod that asks for
# a later toolchain: that is a pin to move, in the manifest.
export GOTOOLCHAIN := 'local'

# A program of the host that is at a place of the machine's choosing cannot be
# a name of the manifest, which names one file per operating system. brew is
# the one the recipes use: whoever runs the homebrew recipes hands it in, as a
# file, through the BREW_BIN the baseline passes; they refuse without it.
export BREW_BIN := env('BREW_BIN', '')

# cgo on macOS compiles with the selected developer directory's own clang and
# SDK (Xcode's toolchain, or the Command Line Tools'), never /usr/bin/clang:
# that one is a shim that runs xcrun, whose cache lives in the per-user temp
# directory, which a sandbox may deny — the build then dies before its first
# C line. Where no developer directory is selected the three stay as the
# environment has them, and go falls back to its own default. Other platforms
# are untouched; a project overrides any of them in its root .justfile.
xcode_dev := if os() == 'macos' { `xcode-select -p 2>/dev/null || true` } else { '' }
xcode_bin := if xcode_dev == '' { '' } else if path_exists(xcode_dev / 'Toolchains/XcodeDefault.xctoolchain/usr/bin/clang') == 'true' { xcode_dev / 'Toolchains/XcodeDefault.xctoolchain/usr/bin' } else if path_exists(xcode_dev / 'usr/bin/clang') == 'true' { xcode_dev / 'usr/bin' } else { '' }
xcode_sdk := if xcode_dev == '' { '' } else if path_exists(xcode_dev / 'Platforms/MacOSX.platform/Developer/SDKs/MacOSX.sdk') == 'true' { xcode_dev / 'Platforms/MacOSX.platform/Developer/SDKs/MacOSX.sdk' } else if path_exists(xcode_dev / 'SDKs/MacOSX.sdk') == 'true' { xcode_dev / 'SDKs/MacOSX.sdk' } else { '' }
export CC := if xcode_bin == '' { env('CC', '') } else { xcode_bin / 'clang' }
export CXX := if xcode_bin == '' { env('CXX', '') } else { xcode_bin / 'clang++' }
export SDKROOT := if xcode_sdk == '' { env('SDKROOT', '') } else { xcode_sdk }

# Hermetic, per-project linter cache (same doctrine as PATH and GOROOT: no
# shared mutable state across repos). Lives under LIMEN_BUILD, so local runs
# behave like CI instead of diverging on cache state.
export GOLANGCI_LINT_CACHE := LIMEN_BUILD / 'cache/golangci-lint'

# just's default recipe is the first one defined, so a project's first own
# recipe replaces this one.
# Show every available recipe — the project's own and the shared `do` tree.
default:
    @just --list

# Print meaningful information about this project.
info:
    @echo "name:     {{ project }}"
    @echo "upstream: $(git remote get-url origin 2>/dev/null || echo '(none)')"
    @echo "semver:   $(git describe --tags --abbrev=0 2>/dev/null || echo '(none)')"
    @echo "commit:   $(git rev-parse --short HEAD 2>/dev/null || echo '(none)')"
    @echo "date:     $(git log --max-count=1 --format=%cd --date=short 2>/dev/null || echo '(none)')"

# Every shared limen task: `just do lint`, `just do build go`, `just do release v1.2.3` — the top level stays the project's.
mod do 'do.just'
