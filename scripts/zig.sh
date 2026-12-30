#!/bin/zsh
set -eu

script_dir="${0:A:h}"
repo_dir="${script_dir:h}"
expected_version="$(<"$repo_dir/.zig-version")"
zig_bin="${RURAL_ZIG:-}"

if [[ -z "$zig_bin" ]] && command -v zig >/dev/null 2>&1; then
  zig_bin="$(command -v zig)"
fi
if [[ -z "$zig_bin" ]]; then
  # Allow platform detection to be overridden for offline tests.
  host_os="${RURAL_ZIG_OSTYPE:-$OSTYPE}"
  host_arch="${RURAL_ZIG_ARCH:-$(uname -m)}"
  case "$host_arch" in
  arm64) host_arch=aarch64 ;;
  esac
  cache_root=""
  case "$host_os" in
  darwin*)
    target_os=macos
    cache_root="$HOME/Library/Caches"
    ;;
  linux*)
    target_os=linux
    cache_root="$HOME/.cache"
    ;;
  esac
  if [[ -n "$cache_root" && ("$host_arch" == aarch64 || "$host_arch" == x86_64) ]]; then
    zig_bin="$cache_root/rural-database/toolchains/zig-$host_arch-$target_os-$expected_version/zig"
  fi
fi
if [[ -z "$zig_bin" || ! -x "$zig_bin" ]]; then
  print -u2 -- "Zig $expected_version not found: put it on PATH or set RURAL_ZIG to its executable (RURAL_ZIG='${RURAL_ZIG:-unset}')."
  exit 1
fi

actual_version="$("$zig_bin" version)"
if [[ "$actual_version" != "$expected_version" ]]; then
  print -u2 -- "RURAL requires Zig $expected_version; selected compiler reports $actual_version."
  exit 1
fi
exec "$zig_bin" "$@"
