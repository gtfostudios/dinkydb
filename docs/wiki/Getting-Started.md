# Getting Started

This guide covers building `dinkydb` from source, initializing a `.dinky` database, running embedded SQL queries, and connecting to a local `dinky serve` daemon.

## Minimal Working Setup

Build the CLI binaries from the repository root:

```sh
cargo build --release -p dinky-cli -p dinky-client
```

Initialize a database file and run a quick SQL statement:

```sh
./target/release/dinky init app.dinky
./target/release/dinky exec app.dinky "CREATE TABLE notes (id INT PRIMARY KEY, body TEXT);"
./target/release/dinky exec app.dinky "INSERT INTO notes VALUES (1, 'hello');"
./target/release/dinky exec app.dinky "SELECT * FROM notes;"
```

Open an interactive shell against that same file:

```sh
./target/release/dinky-client app.dinky
```

## How It Works

`dinkydb` runs in two modes using the same storage engine and `.dinky` file format.

In embedded mode, your process (or `dinky exec` and `dinky-client --file`) opens the `.dinky` file directly with a user-space buffer pool and no background daemon. This suits CLI tools, desktop apps, and single-writer local services.

In server mode, `dinky serve` owns a data directory (`--data-dir`) and multiplexes many `.dinky` databases behind a single shared buffer pool. Clients connect over the native `DNKY` v2 binary protocol on Unix socket `/run/dinkydb/dinkydb-rpc.sock` or TCP port `3466`.

Start a local development server:

```sh
mkdir -p ./data
./target/release/dinky serve --data-dir ./data --rpc-tcp 127.0.0.1:3466 --no-legacy-wire
```

Connect from another terminal:

```sh
./target/release/dinky-client -h 127.0.0.1 -P 3466 -D default
```

Optional Cargo features control extra capabilities at compile time: `io-uring` for Linux `O_DIRECT` async I/O, `locale-icu` for full Unicode collation tables, `legacy-file-import` and `legacy-wire-import` for offline migration via `dinky convert`, and `jni` for Android bindings.

## Common Pitfalls

Do not run `dinky serve` and a separate embedded writer against the same `.dinky` file at the same time. Use `dinky admin` or `dinky-client` while the daemon owns the file.

`dinky init` writes the default `htap-fast` profile settings into the superblock (`page_size = 16384` bytes, `isolation = Si`). Pass `--config dinkydb.toml` at creation time if you want a different page size or isolation level.

## See Also

- [[Home]]
- [[Configuration and Auto-Tune|Configuration-and-AutoTune]]
- [[dinky CLI|dinky-CLI]]
- [[dinky-client|dinky-client]]
- [[Running dinky serve|Running-dinky-serve]]
- [Rust API Reference](https://github.com/gtfostudios/dinkydb/blob/main/docs/reference/rust-api.md)
- [SQL DDL and DML Reference](https://github.com/gtfostudios/dinkydb/blob/main/docs/reference/sql-ddl-dml.md)
