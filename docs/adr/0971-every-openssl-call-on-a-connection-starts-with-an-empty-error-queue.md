# Every OpenSSL call on a connection starts with an empty error queue

* Status: accepted
* Deciders: James Chapman
* Date: 2026-12-25

Technical Story: security audit run-1 (2026-12-22), a failed TLS connection ends other clients' connections

## Context and Problem Statement

OpenSSL keeps errors in a queue that belongs to the thread and not to the connection. `SSL_get_error` looks there before
it looks at the socket. A worker serves many connections, and nothing emptied the queue. A client that closed TCP without
a TLS `close_notify`, or sent a broken record, left an error behind. The next connection on that thread that only had to
wait for its socket was then closed as failed.

The regression test shows this with OpenSSL 3.5.9. With 4.0.4 the next connection is served, because `SSL_get_error`
reads the queue no more. LibreSSL was not run.

## Considered Options

1. Empty the queue directly before each call whose result `SSL_get_error` reads.
2. Empty it after each failure.

## Decision Outcome

Chosen option: 1. `ERR_clear_error()` stands directly before every `SSL_read_ex`, `SSL_write_ex` and `SSL_accept`, inside
the retry loop. It is the rule of the OpenSSL manual for `SSL_get_error`, and it needs no knowledge of who else uses the
thread: libcurl, a hash or a signature check can leave an error too. Option 2 is one forgotten path away from the same
fault.

The rule holds for a build with OpenSSL 4 too: which library a package links is the distribution's choice.

A new call of `SSL_*` input or output needs the same line. It is not redundant where a loop has just come round.

## Links

* [ADR-0054](0054-tls-sockets-stay-non-blocking-for-the-life-of-the-connection.md): the retry loop
* Test: `tests/integration/test_http_server_listener_flow.cpp`, "a failed TLS connection does not end another one on the
  same thread"
