#!/usr/bin/env bash
# Builds the fuzz targets (SPEC 15) and runs them side by side, each for so many seconds. Linux only.
#   scripts/fuzz.sh SECONDS [TARGET...]   all targets when none is named
#   scripts/fuzz.sh --self-test           shows that a planted panic is found
# FUZZ_JOBS says how many run at once (4 when not set).
#
# It needs neither cargo-fuzz nor a nightly compiler, but passes the flags cargo-fuzz passes with `--sanitizer none`.
#
# An input may hold what looks like a name, and a panic may quote it, so the log of a target stays in a file. What is
# said of a failure is where it happened and the input in base64, to be put into a file and given to the target again.
set -euo pipefail
cd "$(dirname "$0")/.."

corpus=fuzz/corpus
artifacts=fuzz/artifacts
host=$(rustc -vV | sed -n 's/^host: //p')
programs=fuzz/target/$host/release

build() {
  python3 scripts/fuzz_seeds.py
  # Without the `--cfg fuzzing` of cargo-fuzz: smoltcp then takes any checksum, and Sift is not built like that
  RUSTFLAGS="-Cpasses=sancov-module -Cllvm-args=-sanitizer-coverage-level=4 \
    -Cllvm-args=-sanitizer-coverage-inline-8bit-counters -Cllvm-args=-sanitizer-coverage-pc-table \
    -Cllvm-args=-sanitizer-coverage-trace-compares -Cllvm-args=-simplifycfg-branch-fold-threshold=0 \
    -Ccodegen-units=1" \
    cargo build --manifest-path fuzz/Cargo.toml --locked --release --target "$host" \
    --target-dir fuzz/target --bins
}

# One target. What a run adds stays in the corpus on this machine.
run() {
  local target=$1 seconds=$2 out
  mkdir -p "$corpus/$target" "$artifacts/$target"
  # A folder for each run, so that nothing old is taken for new
  out=$(mktemp -d "$artifacts/$target/XXXXXX")
  local seeds=()
  if [ -d "fuzz/seeds/$target" ]; then seeds=("fuzz/seeds/$target"); fi
  if "$programs/$target" -max_total_time="$seconds" -max_len=4096 -timeout=10 -rss_limit_mb=2048 \
    -artifact_prefix="$out/" "$corpus/$target" "${seeds[@]}" >"$out/log" 2>&1; then
    awk -v name="$target" '
      / cov: / { for (i = 1; i < NF; i++) if ($i == "cov:") cov = $(i + 1) }
      /^Done / { runs = $2; time = $5 }
      END { printf "%-12s %12d runs in %6d s, %6d edges\n", name, runs, time, cov }' "$out/log"
    return
  fi
  echo "FAILED: $target"
  # Never the line behind this one: it holds the message
  grep -ao 'panicked at [A-Za-z0-9_./-]*:[0-9]*:[0-9]*' "$out/log" | sort -u || true
  grep -ao '^SUMMARY: libFuzzer: [a-z -]*' "$out/log" || true
  local input
  for input in "$out"/{crash,timeout,oom}-*; do
    [ -f "$input" ] || continue
    echo "input: $(base64 -w0 "$input")"
  done
  return 1
}

self_test() {
  local said
  if said=$(run planted 60); then
    echo "the planted panic was not found" >&2
    return 1
  fi
  # Where it was, and the input, but none of the words of the message
  if ! grep -q 'panicked at fuzz_targets/planted.rs:' <<<"$said" || ! grep -q '^input: ' <<<"$said" ||
    ! grep -aqr '^found ' "$artifacts/planted" || grep -aq 'found' <<<"$said"; then
    echo "the planted panic was not told as it should be" >&2
    return 1
  fi
  echo "the planted panic was found, and nothing said of it can be read as text"
}

case ${1:-} in
--self-test)
  build
  self_test
  ;;
--one)
  run "$2" "$3"
  ;;
[1-9]*)
  seconds=$1
  shift
  if [ $# -eq 0 ]; then
    # shellcheck disable=SC2046
    set -- $(sed -n 's/^name = "\(.*\)"$/\1/p' fuzz/Cargo.toml | grep -vx -e sift-fuzz -e planted)
  fi
  build
  # Goes on after a failure, so that one run says all of them, and then fails
  printf '%s\n' "$@" | xargs -P "${FUZZ_JOBS:-4}" -I{} bash scripts/fuzz.sh --one {} "$seconds"
  ;;
*)
  sed -n '2,5s/^# \{0,1\}//p' "$0" >&2
  exit 2
  ;;
esac
