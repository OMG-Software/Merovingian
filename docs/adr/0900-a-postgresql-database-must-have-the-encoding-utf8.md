# A PostgreSQL database must have the encoding UTF8

* Status: accepted
* Deciders: James Chapman
* Date: 2026-12-22

Technical Story: security audit run-1, `injection.send-to-device.event-type-not-utf8-empties-recipient-sync`

## Context and Problem Statement

Matrix text is UTF-8. PostgreSQL checks text only when the database's encoding is one it knows: under `SQL_ASCII`, which
`initdb` chooses in the locale `C` or `POSIX`, it stores any bytes. A stored value that is not UTF-8 breaks the JSON
answer it reaches. Under `LATIN1` and the others PostgreSQL refuses or converts what users may write. The server never
looked at the encoding, and the manual's `createdb` command did not name one. What should the server do?

## Considered Options

* Refuse to open a database whose `server_encoding` is not `UTF8`
* Log a warning and go on
* Check every value before each write

## Decision Outcome

Chosen option: "Refuse". `open_postgresql_connection` reads `server_encoding`, which PostgreSQL reports when a connection
starts, and refuses anything else before a statement runs. Every connection of the store goes through that function: the
start, the write pool, the snapshot readers and `migrate_postgresql_schema_to`. The reason names the encoding and the
section of the user manual with the steps. There is no setting that allows another encoding.

### Positive Consequences

* On PostgreSQL the database itself is a second check behind the check of a request's text, and byte lengths are the
  lengths of the UTF-8 text.

### Negative Consequences

* A server on a `SQL_ASCII` database does not start after the update until its operator has moved the data to a UTF8
  database. The release notes and the user manual have the steps.
* The check reads the encoding, not the rows. PostgreSQL 16 restores a `SQL_ASCII` dump into a UTF8 database without
  checking its text, so the steps dump with `--encoding=UTF8`, which refuses a value that is not UTF-8.
* A test cluster made by `initdb` in the locale `C` needs `--encoding=UTF8`.

## Pros and Cons of the Options

### Log a warning

* Bad, because the server then runs with a control missing, and the operator learns of it from a log line.

### Check every value before each write

* Good, because it would hold for SQLite too.
* Bad, because one writer that forgets the check brings the fault back. Text is checked where a request is read.
