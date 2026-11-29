# Source snapshot

This tree is a copy of the analyzer source that was on the measurement machine at monorepo commit `db0bbae16a5ce600a91dc110cbdbcd9a7dc123e4`.

It is later than every release file named in the paper. It did not produce the November counts. The Rust CLI is `cli-rust`. The TypeScript analyzer is `static-analyzer`. `node_modules` is not included.

The only release file in `binaries/` was compiled from `02d25ce31da5c016198ca801de9c90ff8cc47aa5` with a dirty work tree. That commit is not this snapshot. The commits compiled into the other four release files were not recorded, and those files are not in this repository.
