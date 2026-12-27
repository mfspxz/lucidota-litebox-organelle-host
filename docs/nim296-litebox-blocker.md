# NIM-296 rows 66/67/69/71 — blocker receipt (2026-12-24)

Integration tests written: `tests/nim296_rows66_71.rs` (8 tests: measured
sandbox honesty, seccomp deny-by-default advertisement, receipt census
seal/verify/tamper, organelle registration + run-capability denial).

They cannot execute yet: `cargo test --offline -j1 --test nim296_rows66_71`
fails compiling the path dependency `litebox_shim_linux`
(`~/workspace/litebox/litebox/litebox_shim_linux/src/syscalls/file.rs:377`:
`impl path::Arg` — unresolved module `path`, E0433). That tree is outside
this lane's owner set (litebox-organelle-host is lane 2; litebox itself is
not), and the host tree also carries another lane's uncommitted
manifest.rs/tarball.rs/receipts edits, untouched here.

Exact prerequisite: fix the `path::Arg` import/resolution in
litebox_shim_linux (or pin a compiling litebox revision), then run
`cargo test --offline -j1 --test nim296_rows66_71` in
litebox-organelle-host and flip these four rows to integrated with the
result. Until then: integrated-blocker-receipt, NOT proven.

## RESOLVED 2026-12-27 (night lane C)
Fixed in litebox `076f56d`: `do_open`/`do_open_impl` path is `&str`
(fs::Resolver::open takes &str); dropped dangling `path::Arg`/`as_rust_str`.
`cargo test --offline -j2 --test nim296_rows66_71`: 8 passed.
`cargo test --offline -j2 --lib`: 21 passed. Rows 66/67/69/71 C1+C2 flipped
integrated-blocker-receipt -> integrated in nim-2000 integration-ledger.csv.
