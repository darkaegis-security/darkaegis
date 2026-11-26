# DarkAegis SQLite source override

This directory is `libsqlite3-sys` 0.38.2 (MIT), copied from the published
crate. Its Rust binding and build logic are unchanged. Only
`sqlite3/sqlite3.c`, `sqlite3/sqlite3.h`, and `sqlite3/sqlite3ext.h` are replaced
with the [official SQLite 3.53.4 amalgamation](https://www.sqlite.org/download.html).
This endpoint distribution omits the unused SQLCipher sources.

Source archive: `sqlite-amalgamation-3530400.zip` from
`https://www.sqlite.org/2026/sqlite-amalgamation-3530400.zip`.

- Archive SHA3-256: `628a44cfe82c66aed1ccbbe85a562d2e33ebe64b3288981ed76285612227934e`
- `sqlite3.c` SHA3-256: `67f423e9ebbbdc473cbc4772c872ee6b89f31fde4ed0279a5c25d5f65c043a16`
- `sqlite3.h` SHA3-256: `89d0de498b1012938bb78dc18b68fea52e26f7f7b6db6347d126a2e58b86a05c`
- `sqlite3ext.h` SHA3-256: `1b7a0ee438bb5c2896d0609c537e917d8057b3340f6ad004d2de44f03e3d3cca`
- Expected `sqlite_source_id()`: `2026-07-24 19:02:57 bf7c7f30031888f4e796e429ab3978879485813aaca6f641c7b33e4e09459bcc`

The two SHA3-256 values match SQLite's published download and release pages.
`darkaegis-storage` tests the linked version and source ID. The local alert
store refuses a different SQLite version before opening a database. Keep the
path patch in the workspace root and the source files together; reverting just
one would silently reintroduce the older bundled source.

This override addresses the known older SQLite source. It does not establish
power-loss, ENOSPC, total-sidecar-size, or supported-filesystem safety.
