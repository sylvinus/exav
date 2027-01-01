# exav: build, test, and the daily prebuilt-database pipeline.
#
# `make exavdb` is the intended production flow: fetch the ClamAV signatures with
# Cisco's own updater, then compile a prebuilt `.exavdb` that CLI instances load
# directly (a near-instant, low-memory cold start). Building the full main+daily
# set needs about 2 GB of RAM.

CARGO   ?= cargo
EXAV    ?= ./target/release/exav
DBDIR   ?= exav-db
EXAVDB  ?= exav.exavdb
NEXTEST  = $(CARGO) nextest run --config-file scripts/nextest.toml $(NEXTEST_ARGS)

.DEFAULT_GOAL := build
.PHONY: build release test test-native need-nextest test-yara-diff test-yara-diff-rules need-yr test-oracles test-inno test-packers test-wasm test-js test-viewer test-www test-formats formats test-helm wasm-sizes lint fmt msrv stack-frames release-binaries exec-check compiled-once deps-review stats stats-full av-audit miri publish-check publish npm-publish-check fuzz db exavdb cache daily clean www-dev www-build help

## build: compile the release binary
build release:
	$(CARGO) build --release

## test: EVERY test exav owns: native feature matrix, wasm32, the WASM bindings'
##       JS suites, the viewer's and the docs build. The one command to run
##       before pushing. Needs `wasmtime` (test-wasm), wasm-bindgen-cli
##       (test-viewer) and node (test-js, test-viewer, test-www); the
##       sub-targets below run each part alone.
##
##       Excludes fuzzing and the two DIFFERENTIAL harnesses, which check exav
##       against another engine rather than against its own contract:
##       `scripts/difftest.sh` and `make test-yara-diff`.
##
##       For the fast inner loop use `cargo test` directly, but note it is a
##       SUBSET: feature-gated test files compile to zero tests without their
##       feature and report green having checked nothing.
test:
	$(MAKE) test-native
	$(MAKE) test-wasm
	$(MAKE) test-js
	$(MAKE) test-viewer
	$(MAKE) test-www

## test-native: the full native test matrix (every feature pass CI runs, no wasm).
##              CI's `test` job runs this target.
##              Needs cargo-nextest (scripts/nextest.toml).
test-native: need-nextest
	$(NEXTEST) --workspace
	# cargo-nextest does not run the documentation examples. `--doc` ignores
	# `doctest = false`, which these set.
	$(CARGO) test --workspace --exclude exav-core --exclude exav-render --exclude exav-render-shared --doc
	# The CLI as shipped: a `--workspace` build unifies features across crates,
	# so it can hide an exav-core feature that `exav` itself does not forward.
	$(NEXTEST) -p exav --features http
	$(NEXTEST) -p exav-core --features http
	$(NEXTEST) -p exav-unpack --features checksums
	$(NEXTEST) -p exav-core --features checksums --test all checksums_are_verified
	$(NEXTEST) -p exav-unpack --no-default-features --features all-formats
	# `_unstable-internals` only makes modules public and adds the suite that
	# uses them: the other tests run the same code as in the passes above.
	$(NEXTEST) -p exav-core --features _unstable-internals --test all bytecode_gating
	# Minimal build: compiles the `cfg(not(feature = ...))` fallbacks every other
	# pass hides: the paths that must report unsupported rather than clean.
	$(NEXTEST) -p exav-core --no-default-features
	$(NEXTEST) -p exav-unpack --no-default-features
	$(NEXTEST) -p exav-imagehash --no-default-features
	# The two text views of the scanner, each without the other and without
	# `phishing`, which judges their links.
	$(CARGO) check -p exav-core --no-default-features --features qr
	$(CARGO) check -p exav-core --no-default-features --features text
	# Each format feature on its own: a whole feature set can hide a format
	# that only compiles because another one brought its dependency in.
	scripts/check-features.sh
	# ALZ and EGG carry their own bzip2 and LZMA decoders, which must work
	# without the `bzip2` and `lzip` features.
	$(NEXTEST) -p exav-unpack --no-default-features --features alz,egg --test all -- alz egg
	# Crash containment, which only runs when a decoder can be asked to fail.
	# Without this pass the tests that check it skip themselves and the whole
	# question goes unasked. A scanner that dies on crafted input and exits 0
	# is indistinguishable, to a pipeline reading `$$?`, from a clean scan.
	$(NEXTEST) -p exav-unpack --features _testing-faults panic_containment
	$(NEXTEST) -p exav --features _testing-faults --test decoder_crash
	# ICAP scans in the worker pool: a scan held, a worker killed or aborted,
	# which a test can only ask for in this build. Without it they skip.
	$(NEXTEST) -p exav --features _testing-faults --test icap_pool
	# The parts of exav-render that hold their own unit tests, which the
	# `-p exav-render` passes below do not run.
	$(NEXTEST) -p exav-render-shared --all-features
	$(NEXTEST) -p exav-render-cad --all-features
	$(NEXTEST) -p exav-render-pdf --features text-pdf,qr,jp2
	# DWG and DXF, behind exav-render's `dwg` feature, alone, as @exav/viewer's
	# DWG module builds it (the workspace pass runs them with the other features).
	$(NEXTEST) -p exav-render --no-default-features --features dwg
	# The 3D models, invoices and DICOM, as @exav/viewer's modules build them,
	# then 3MF, which has a module of its own there.
	$(NEXTEST) -p exav-render --no-default-features --features ifc,step,invoice,dicom,stl,obj,ply,gltf
	$(NEXTEST) -p exav-render --no-default-features --features threemf
	# Markdown, behind `markdown`, as @exav/viewer's text module builds it.
	$(NEXTEST) -p exav-render --no-default-features --features markdown
	# JSON, XML and diff lines, behind `text-view`, as @exav/viewer's text
	# module builds them.
	$(NEXTEST) -p exav-render --no-default-features --features text-view
	# The office converters (spreadsheets, presentations, text documents),
	# behind `office-*`, as @exav/viewer's sheets, slides and docs modules
	# build them: each alone, since slides compile part of sheets. All of them
	# together run in the `text-office` pass below.
	# `office-csv` is CSV into XLSX, with the XLSX writer and none of the
	# readers, as the viewer's sniff module builds it.
	$(NEXTEST) -p exav-render --no-default-features --features office-csv
	$(NEXTEST) -p exav-render --no-default-features --features office-sheets
	$(NEXTEST) -p exav-render --no-default-features --features office-slides,_office-test-util
	$(NEXTEST) -p exav-render --no-default-features --features office-docs,_office-test-util
	# The text a reader sees, behind `text` (HTML, Office XML parts, drawings)
	# and `text-pdf` (PDF, through exav-render's copies of hayro: its own pass,
	# so that the default passes do not run with it). `pdf-pages` is what
	# exav-unpack's PDF parser reads for it.
	$(NEXTEST) -p exav-unpack --features text
	$(NEXTEST) -p exav-render --no-default-features --features text
	$(NEXTEST) -p exav-unpack --features text,pdf-pages -- pdf hayro
	$(NEXTEST) -p exav-render --no-default-features --features text-pdf
	# A PDF's pages drawn (`pdf`), and the exav-render command (`cli`).
	$(NEXTEST) -p exav-render --no-default-features --features cli
	# And the codes drawn pages hold, those of Office files too (`cli` draws
	# them), and JPEG XL.
	$(NEXTEST) -p exav-render --features cli,jxl,qr
	# The daemon's thumbnails, and the HTTP scans that a test holds, times out
	# or kills, which it can only ask for with `_testing-faults`.
	$(NEXTEST) -p exav --features thumbnail -- thumbnail picture_is_drawn
	$(NEXTEST) -p exav --features thumbnail,_testing-faults --test http_server
	$(NEXTEST) -p exav-core --features text-pdf --test all visible_text
	$(NEXTEST) -p exav-grep --features text-pdf --test text
	# The office formats' text (DOC, XLS, PPT, RTF, flat OpenDocument, iWork...),
	# behind `text-office`.
	$(NEXTEST) -p exav-render --no-default-features --features text-office,_office-test-util
	$(NEXTEST) -p exav-core --features text-office --test all visible_text
	$(NEXTEST) -p exav-grep --features text-office --test text --test text_office
	$(NEXTEST) -p exav --features text-office --test office_text
	# QR codes in images (`qr`, a default of exav and exav-grep): `--qr` in
	# exav, and the exav-qr command (a second binary of exav-grep, tested with
	# it). exav-render's reader and exav-core's scan of codes run in the
	# workspace pass, which builds them with `qr`.
	$(NEXTEST) -p exav-grep
	$(NEXTEST) -p exav
	# A build without `qr`, `phishing` or `dlp` refuses their options.
	$(NEXTEST) -p exav --no-default-features --features yara,zip --test qr --test detect
	# And the codes the pages of a PDF draw, which a build with the PDF text
	# reader (`text-pdf`, hayro) reads besides the pictures of the file.
	$(NEXTEST) -p exav-render --features qr,text-pdf --test qr
	$(NEXTEST) -p exav-core --features qr,text-pdf --test all qr::
	$(NEXTEST) -p exav-grep --features text-pdf
	$(NEXTEST) -p exav --features text-pdf --test qr
	# And the codes the pages of Office files draw (`qr` with `office-draw`).
	$(NEXTEST) -p exav-core --features qr,office-draw --test all qr::
	$(NEXTEST) -p exav-grep --features office-draw --test qr
	$(NEXTEST) -p exav --features office-draw --test qr
	# The compressor and nesting cases of allmatch_parity are behind
	# exav-core's own format features, which `all-formats` does not name.
	$(NEXTEST) -p exav-core --features gzip,bzip2,xz,zip,tar --test all allmatch_parity
	# The viewer's wasm crate, natively: its own workspace, so `--workspace`
	# does not reach it, and neither do the settings of scripts/nextest.toml.
	$(CARGO) nextest run --manifest-path crates/exav-viewer/Cargo.toml --all-features
	# The check that no released file holds a path of its build machine.
	scripts/test-build-paths.sh
	# The Rust reader that stats.py and deps-review.py count `unsafe` with, and the
	# dependency review's counts and feature switches (on cargo tree output), and
	# what the release stats count as worse.
	python3 -I scripts/test-rustlex.py
	# The check of exav-render's layers, on small crates.
	python3 -I scripts/test-check-layers.py
	python3 -I scripts/test-deps-review.py
	python3 -I scripts/test-stats.py
	# The release notes made from the changelog.
	python3 -I scripts/test-release-notes.py
	# Which version's image moves `latest`.
	python3 -I scripts/test-docker-latest.py
	# What `make exec-check` finds, on programs built here.
	python3 -I scripts/test-exec-check.py

need-nextest:
	@if ! $(CARGO) nextest --version >/dev/null 2>&1; then \
		v=$$(sed -n 's/^nextest-version = "\(.*\)"/\1/p' scripts/nextest.toml); \
		echo "test-native: cargo-nextest is not installed; install it with 'cargo install cargo-nextest --locked --version $$v'" >&2; \
		exit 1; \
	fi

## test-yara-diff: the yara-x A/B differential harness. Compiles the SAME rules
##                 with both engines and asserts equal matching-rule sets. NOT
##                 part of `make test`, for the same reason the clamav harness
##                 (scripts/difftest.sh) isn't: a differential test
##                 measures exav against another engine, so it can go red because
##                 the OTHER engine changed. That is a research signal, not a
##                 merge gate, and it does not belong on the path a contributor
##                 runs before pushing.
##
##                 yara-x is invoked as the `yr` BINARY, not linked as a crate.
##                 As a dependency it drags in ~83 extra crates, 21 of them
##                 cranelift/wasmtime; exav's own build contains no JIT backend
##                 at all, and a crate in the graph can reach a shipped artifact
##                 in a way a program on PATH cannot.
##
##                 Install the oracle with `cargo install yara-x-cli`, or point
##                 EXAV_DEBUG_YR_BIN at a build. A plain `cargo test` skips these
##                 tests without `yr` (so a machine without it passes the normal
##                 suite); this target fails instead when `yr` is missing, and
##                 when EXAV_DEBUG_YARA_CORPUS (a directory of .yar/.yara files
##                 for the coverage suite) is unset or not a directory. Run it
##                 when you touch the YARA engine.
test-yara-diff: need-yr
	@if [ ! -d "$$EXAV_DEBUG_YARA_CORPUS" ]; then \
		echo "test-yara-diff: EXAV_DEBUG_YARA_CORPUS must name a directory of .yar/.yara files (the coverage suite checks nothing without it); 'make test-yara-diff-rules' runs the rest" >&2; \
		exit 1; \
	fi
	$(CARGO) test -p exav-core --test yara_difftest --test yara_coverage_difftest -- --nocapture

## test-yara-diff-rules: test-yara-diff without the corpus suite (no corpus
##                 variable needed). This is what CI runs: the corpus is not in
##                 the repository.
test-yara-diff-rules: need-yr
	$(CARGO) test -p exav-core --test yara_difftest -- --nocapture

# Fails when yara-x's `yr` is not found (EXAV_DEBUG_YR_BIN, else PATH).
need-yr:
	@yr="$${EXAV_DEBUG_YR_BIN:-yr}"; \
	if ! "$$yr" --version >/dev/null 2>&1; then \
		echo "yara-diff: yr (yara-x CLI) not found as '$$yr'; install it with 'cargo install yara-x-cli' or set EXAV_DEBUG_YR_BIN" >&2; \
		exit 1; \
	fi

## test-oracles: exav-unpack's LZFSE, LZVN and DCL decoders against the
##               reference ones (Apple's lzfse, zlib's blast), compiled with
##               sanitizers from their fetched sources into target/oracles by
##               crates/exav-unpack/tests/oracle/build.sh. Needs the network
##               and a C compiler with AddressSanitizer. Run by the nightly.
test-oracles:
	crates/exav-unpack/tests/oracle/build.sh $(CURDIR)/target/oracles
	EXAV_LZFSE_ORACLE=$(CURDIR)/target/oracles/lzfse_oracle \
	EXAV_DCL_ORACLE=$(CURDIR)/target/oracles/dcl_oracle \
	  $(CARGO) test -p exav-unpack --lib -- --ignored oracle

## test-inno: exav-unpack's Inno Setup reader over Inno Setup's own released
##            installers (crates/exav-unpack/tests/inno/installers.txt): every
##            file listed must come out whole with its stored SHA-256. Fetches
##            them into target/inno, refusing a file whose hash differs from
##            the list. Needs the network. Run by the nightly.
test-inno:
	crates/exav-unpack/tests/inno/fetch.sh $(CURDIR)/target/inno
	EXAV_DEBUG_INNO_DIR=$(CURDIR)/target/inno \
	  $(CARGO) test -p exav-unpack --lib -- --ignored --nocapture released_installers

## test-packers: the PE emulator over packed programs from real packers
##               (crates/exav-unpack/tests/packers/samples.txt): the files
##               must come back as images, with the code of the original where
##               the list has one. Fetches them into corpus/ at the dataset
##               commit the list pins, refusing a file whose hash differs.
##               Needs the network; takes a few minutes. Not in `make test`;
##               run by the nightly.
test-packers:
	python3 -I scripts/fetch-packed-pe.py $(CURDIR)/corpus
	$(CARGO) test --release -p exav-unpack --test all -- --ignored --nocapture pe_emulation_corpus

## test-js: the exav-unpack-wasm JavaScript suites: vitest units plus the
##          playwright browser e2e against a freshly built pkg/. This is the
##          published npm package's public API; no cargo test reaches it.
test-js:
	./scripts/test-js.sh

## test-viewer: @exav/viewer: its wasm modules built from the current source,
##              vitest units, then the package built and checked as `npm publish`
##              would upload it, the sink and wasm-import gates, and the demo
##              built for production and driven in Chromium, Firefox (headed
##              on a virtual display where xvfb-run exists) and WebKit under
##              its Content-Security-Policy, every file it lists opened.
##              EXAV_BROWSER=chromium|firefox|webkit runs the browser passes in
##              that browser only (scripts/test-viewer.sh documents it). The
##              archive plugin's peer, exav-unpack-wasm's pkg/, is rebuilt from
##              the current source too. Needs wasm-bindgen-cli at the version
##              crates/exav-viewer pins.
test-viewer:
	./scripts/test-viewer.sh

## test-www: type-check and build the exav.org docs site (broken links, bad
##           frontmatter, sidebar entries pointing at deleted pages).
test-www:
	./scripts/test-www.sh

## formats: write what is generated from the format registry
##          (formats/registry.json): the viewer's summary sentence in the
##          READMEs and the site. The site's formats page reads the registry
##          itself.
formats:
	node scripts/formats.mjs generate

## test-formats: the format registry against the extractor's formats, the
##               scanner's file types, the viewer's plugins, and the pages
##               generated from it (test-www runs it too; the viewer's and the
##               scanner's own registry tests are in test-viewer and test-native).
test-formats:
	node scripts/formats.mjs check

## test-helm: render-check the Helm chart (render guards, hardening settings,
##            packaging). Needs `helm` on PATH, no cluster. CI runs `ct lint`
##            in addition. See scripts/test-helm.sh.
test-helm:
	./scripts/test-helm.sh

## test-wasm: run the extractor, core and PE emulator unit tests on 32-bit wasm32-wasip1 under wasmtime
##            (catches integer/capacity-overflow bugs a 64-bit host hides).
##            Needs `wasmtime` on PATH (or $$WASMTIME). See scripts/test-wasm.sh.
test-wasm:
	./scripts/test-wasm.sh

## wasm-sizes: per-format exav-unpack WASM size table (how big is a min extractor)
wasm-sizes:
	./scripts/wasm-format-sizes.sh

## lint: rustfmt, exav-render's layers, every clippy pass and a `cargo check` of
##       every target of the fuzz crate (its own workspace, which no test target
##       compiles; the stable toolchain is enough). CI and scripts/release.sh
##       run this target.
lint:
	$(CARGO) fmt --all --check
	# exav-render's layers: the base uses no part, a part no other part.
	python3 -I scripts/check-layers.py
	$(CARGO) clippy --all-targets --features exav-core/http -- -D warnings
	# `_unstable-internals` is not in the default build: its tooling, examples
	# and `bytecode_gating` test need their own pass.
	$(CARGO) clippy -p exav-core --all-targets --features _unstable-internals -- -D warnings
	# The parts of exav-render with all they hold, tests included.
	$(CARGO) clippy -p exav-render-shared --all-targets --all-features -- -D warnings
	$(CARGO) clippy -p exav-render-cad --all-targets --all-features -- -D warnings
	$(CARGO) clippy -p exav-render-pdf --all-targets --features text-pdf,qr,jp2 -- -D warnings
	$(CARGO) clippy -p exav-render --all-targets --features dwg -- -D warnings
	$(CARGO) clippy -p exav --all-targets --no-default-features --features yara,zip -- -D warnings
	$(CARGO) clippy -p exav-render --all-targets --no-default-features --features ifc,step,invoice,dicom,stl,obj,ply,gltf -- -D warnings
	$(CARGO) clippy -p exav-render --all-targets --no-default-features --features markdown -- -D warnings
	$(CARGO) clippy -p exav-render --all-targets --no-default-features --features text-view -- -D warnings
	$(CARGO) clippy -p exav-render --all-targets --no-default-features --features text-pdf -- -D warnings
	$(CARGO) clippy -p exav-render --all-targets --no-default-features --features cli -- -D warnings
	# Office drawing, a feature a format: each alone.
	$(CARGO) clippy -p exav-render --all-targets --no-default-features --features docx -- -D warnings
	$(CARGO) clippy -p exav-render --all-targets --no-default-features --features xlsx -- -D warnings
	$(CARGO) clippy -p exav-render --all-targets --no-default-features --features pptx -- -D warnings
	$(CARGO) clippy -p exav-render --all-targets --no-default-features --features office-csv -- -D warnings
	$(CARGO) clippy -p exav-render --all-targets --no-default-features --features office-sheets -- -D warnings
	$(CARGO) clippy -p exav-render --all-targets --no-default-features --features office-slides -- -D warnings
	$(CARGO) clippy -p exav-render --all-targets --no-default-features --features office-docs -- -D warnings
	$(CARGO) clippy -p exav-render --all-targets --no-default-features --features office,_office-test-util -- -D warnings
	$(CARGO) clippy -p exav-render --all-targets --no-default-features -- -D warnings
	$(CARGO) clippy -p exav-render --all-targets --no-default-features --features text-office,_office-test-util -- -D warnings
	$(CARGO) clippy -p exav-core --all-targets --features text-office -- -D warnings
	$(CARGO) clippy -p exav-grep --all-targets --features text-office -- -D warnings
	$(CARGO) clippy -p exav-unpack --all-targets --features text,pdf-pages -- -D warnings
	$(CARGO) clippy -p exav-render --all-targets --features qr -- -D warnings
	$(CARGO) clippy -p exav-core --all-targets --features qr -- -D warnings
	# `qr` is a default of exav and exav-grep: the first two are the shipped
	# builds, the no-default ones the builds without it.
	$(CARGO) clippy -p exav-grep --all-targets -- -D warnings
	$(CARGO) clippy -p exav --all-targets -- -D warnings
	$(CARGO) clippy -p exav-grep --all-targets --no-default-features -- -D warnings
	$(CARGO) clippy -p exav-render --all-targets --features qr,text-pdf -- -D warnings
	$(CARGO) clippy -p exav-core --all-targets --features qr,text-pdf -- -D warnings
	$(CARGO) clippy -p exav-grep --all-targets --features text-pdf -- -D warnings
	$(CARGO) clippy -p exav --all-targets --features text-pdf -- -D warnings
	$(CARGO) clippy -p exav --all-targets --features thumbnail,_testing-faults -- -D warnings
	# What the Docker image and the release binaries are built with.
	$(CARGO) clippy -p exav --all-targets --features full -- -D warnings
	# Every fuzz target compiles.
	$(CARGO) check --manifest-path fuzz/Cargo.toml --bins

## fmt: format the code
fmt:
	$(CARGO) fmt

## msrv: build the workspace on the `rust-version` floor declared in Cargo.toml.
##       CI runs this, so a version nobody verifies drifts upward the
##       first time someone uses a newer feature, silently breaking anyone who
##       pinned the toolchain we promised.
##       `rustup run` rather than `cargo +VERSION`: the `+toolchain` prefix is a
##       rustup *shim* feature, so it fails with "no such command" whenever
##       $(CARGO) is a real cargo binary instead of the shim.
msrv:
	@v=$$(sed -n 's/^rust-version = "\(.*\)"/\1/p' Cargo.toml | head -1); \
	  rustup toolchain install $$v --profile minimal >/dev/null 2>&1 || true; \
	  echo "checking MSRV $$v"; rustup run $$v cargo check --workspace --all-targets

## stack-frames: the stack frames of the functions that recurse into nested input
##               (container walks, shape and block walks of the converters), read
##               from release builds. A frame over 16 KiB is a value held while the
##               next level is read, once per level; see scripts/stack-frames.py.
stack-frames:
	$(CARGO) build --release -p exav
	$(CARGO) test --release -p exav-render --features office-docs,office-slides,office-sheets --test nesting --no-run
	python3 -I scripts/stack-frames.py $(EXAV) \
	  $$(ls -t target/release/deps/nesting-* | grep -v '\.d$$' | head -1)

# The released commands that compiled-once and exec-check both read.
release-binaries:
	$(CARGO) build --release -p exav
	$(CARGO) build --release -p exav-grep
	$(CARGO) build --release -p exav-grep --bin exav-qr
	$(CARGO) build --release -p exav-unpack
	# With the settings of release.yml.
	CARGO_PROFILE_RELEASE_LTO=thin CARGO_BUILD_JOBS=1 $(CARGO) build --release -p exav-render --features cli

## exec-check: no released binary holds a call that starts a program (`execve`,
##             `posix_spawn`, `system`, `fork`, `std::process::Command`), but
##             what scripts/exec-check.py lists with its reason. Needs `nm`.
exec-check: release-binaries
	$(CARGO) build --release -p exav-pe-emu
	$(CARGO) build --release -p exav-imagehash
	python3 -I scripts/exec-check.py target/release/exav target/release/exav-grep \
	  target/release/exav-qr target/release/exav-unpack target/release/exav-render \
	  target/release/exav-pe-emu target/release/exav-imagehash

## compiled-once: the code of exav's crates is compiled once in a binary: no
##                 function defined by two crates, no reader compiled for two
##                 types, no generic family outside the list in
##                 scripts/compiled-once.py. Builds each binary alone, as the
##                 release workflow does (the package set changes the binary),
##                 and the wasm with its names kept. Needs `nm` and `c++filt`.
compiled-once: release-binaries
	$(CARGO) build --release --manifest-path crates/exav-unpack-wasm/Cargo.toml \
	  --target wasm32-unknown-unknown --config profile.release.strip=false
	python3 -I scripts/compiled-once.py target/release/exav target/release/exav-grep \
	  target/release/exav-qr target/release/exav-unpack target/release/exav-render \
	  crates/exav-unpack-wasm/target/wasm32-unknown-unknown/release/exav_unpack_wasm.wasm

## deps-review: the dependency report of docs/DEPENDENCIES.md ("Lifecycle"):
##              versions, release age, `unsafe` (and without what the register's
##              feature switches remove), vendored copies against their
##              upstream. Queries crates.io, GitHub and PyPI; `DEPS_ARGS=--offline`
##              uses the last answers.
deps-review:
	python3 -I scripts/deps-review.py $(DEPS_ARGS)

## stats: the Stats page's counts (lines of Rust, `unsafe`, crates, formats,
##        tests) of the working tree as it is on disk, each beside the last
##        release's, the worse ones marked; fails if there is one. Quick,
##        writes only into target/stats-candidate. `STATS_ARGS=--against 0.0.2`
##        picks the release to compare with.
stats:
	python3 -I scripts/stats.py tree $(STATS_ARGS)

## stats-full: `make stats` plus the sizes of what the release publishes
##             (`--build`) and exav's time and memory against the last release
##             and clamscan (`--bench`). Builds and times: slow, run it on a
##             quiet machine; the requirements are those of the RELEASING.md step
##             "The new version against the earlier ones".
stats-full:
	python3 -I scripts/stats.py tree --build --bench $(STATS_ARGS)

## av-audit: scan the tree (tracked files and new ones not ignored) with a real engine and signature set, to catch
##           a committed fixture that other people's scanners will detect. Run it
##           when fixtures change, not on every release: it needs `clamscan` and
##           a signature directory ($(DBDIR), via `make db`), neither of which is
##           present on most machines, so as a release gate it would skip
##           exactly where it mattered. An independent engine on purpose: asking
##           exav whether exav's own tree is clean answers the wrong question.
av-audit:
	@command -v clamscan >/dev/null 2>&1 || \
	  { echo "av-audit needs clamscan (apt install clamav / brew install clamav)"; exit 1; }
	@[ -d $(DBDIR) ] || { echo "av-audit needs $(DBDIR); run 'make db'"; exit 1; }
	@echo "scanning $$(git ls-files --cached --others --exclude-standard | wc -l | tr -d ' ') files with $(DBDIR) (tracked, and new ones not ignored)"
	@hits=$$(git ls-files -z --cached --others --exclude-standard | xargs -0 clamscan -d $(DBDIR) --no-summary 2>/dev/null \
	          | grep -v -e ': OK$$' -e ': Empty file$$' || true); \
	  if [ -n "$$hits" ]; then echo "$$hits"; \
	    echo "-> mask these (see crates/exav-unpack/tests/fixtures/README.md)"; exit 1; \
	  fi; \
	  echo "no detections"

## miri: run the container-walking tests of exav-unpack under Miri, which checks
##       the `unsafe` inside dependencies (memchr, the compression and crypto
##       crates) along real code paths. Needs a nightly toolchain with the
##       component: `rustup toolchain install nightly --component miri`.
##       A subset, chosen by test-name filter in MIRI_TESTS: Miri runs code
##       orders of magnitude slower, and the decoder round-trip tests alone take
##       hours. Its own target dir, so it never invalidates the normal build.
MIRI_TESTS ?= formats::zip formats::cpio formats::tar formats::iso formats::partition formats::cab
miri:
	CARGO_TARGET_DIR=target/miri rustup run nightly cargo miri test -p exav-unpack --lib -- $(MIRI_TESTS)

## fuzz: smoke-build the fuzz targets
fuzz:
	cd fuzz && $(CARGO) build

## db: download the ClamAV signature DB into $(DBDIR) with Cisco's cvdupdate
db:
	@command -v cvd >/dev/null 2>&1 || pip3 install --user cvdupdate || \
		pip3 install --user --break-system-packages cvdupdate
	cvd config set --dbdir $(DBDIR)
	cvd update

## exavdb: download fresh signatures and compile the prebuilt database ($(EXAVDB))
exavdb: build db
	$(EXAV) -d $(DBDIR) --build-db $(EXAVDB)

## cache: deprecated alias for `make exavdb`
cache: exavdb

## daily: alias for `make exavdb`; run from cron to refresh the distributed database
daily: exavdb

## clean: remove build artifacts (keeps $(DBDIR) and $(EXAVDB))
clean:
	$(CARGO) clean

## www-dev: run the exav.org docs site (Astro Starlight) dev server (www/)
www-dev:
	cd www && ([ -d node_modules ] || npm install) && npm run dev

## www-build: build the static exav.org docs site into www/dist
www-build:
	cd www && ([ -d node_modules ] || npm install) && npm run build

# Both delegate to scripts/release.sh, which owns the publish order and the
# pre-publish gate. One list, in one place: the order is the crate graph and a
# crate cannot go up before the crates it depends on exist on the registry, so a
# list that drifts fails partway and leaves some crates at the new version and
# some not, and a published version can be yanked but never replaced or reused,
# so a botched run burns that version number permanently.

## publish-check: run the pre-publish gate and dry-run every crate, publishing nothing
publish-check:
	./scripts/release.sh --dry-run

## publish: gate, stop for review, then publish every crate in dependency order
publish:
	./scripts/release.sh

# The npm package is published from the CRATE directory, never from `pkg/`.
# `wasm-pack` writes its own `package.json` into `pkg/`, so running `npm publish`
# in there ships that one instead: different `files`, different `main`, and none
# of the metadata. Only the tracked manifest describes what should go out, and
# this target is what pins the choice.
## npm-publish-check: pack the npm bindings without publishing, and list contents
npm-publish-check:
	cd crates/exav-unpack-wasm && npm pack --dry-run

## help: list targets
help:
	@grep -E '^## ' $(MAKEFILE_LIST) | sed 's/^## /  /'
