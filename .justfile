import '.justfiles/release.just'

export RELEASE_BUMP_BRANCH := "sandbox"

test: build-bin clippy fmt
  cargo test --locked

build-bin:
  cargo build --bins --locked

clippy:
  cargo clippy --locked --all-targets --all-features

fmt:
  cargo fmt --all -- --check

release:
  @bash .github/scripts/release-develop.sh

coverage:
  CARGO_INCREMENTAL=0 RUSTFLAGS='-Cinstrument-coverage' LLVM_PROFILE_FILE='coverage-%p-%m.profraw' cargo test
  grcov . --binary-path ./target/debug/deps/ -s . -t html --branch --ignore-not-existing --ignore '../*' --ignore "/*" -o target/coverage/html
  firefox target/coverage/html/index.html
  rm -rf *.profraw
