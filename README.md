# Garlic server

Clone with `git clone --recurse-submodules`. The `common` submodule pins the shared wire protocol and storage crates to a specific Garlic client revision.

Build the coordinator with `cargo build --release --locked -p garlic-coordinator`. Build the subscription registry with `cargo build --release --locked --manifest-path registry/Cargo.toml`. Linux service templates and packaging live in `deploy/linux`.
