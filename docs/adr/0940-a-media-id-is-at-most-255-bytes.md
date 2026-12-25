# A media ID is at most 255 bytes

* Status: accepted
* Date: 2026-12-24

## Context and Problem Statement

The media ID in `GET .../media/download/{serverName}/{mediaId}` and the thumbnail routes is chosen by the caller. For
another server's media it becomes part of a stored row, and only the request line (8 KiB) limited it. The Matrix
specification calls it opaque and limits its characters, not its length.

## Considered Options

* At most 255 bytes, checked by one function that every media ID check uses.
* No limit.
* A limit per route.

## Decision Outcome

Chosen option: one limit of 255 bytes, `media::max_media_id_bytes` in `MediaIdSupport.hpp`, the same size as the other
Matrix identifiers ([ADR-0914](0914-an-id-a-client-chooses-is-at-most-255-bytes-before-it-is-stored.md)). A longer ID
is answered by each check as an ID with a forbidden character is. The IDs this server mints are 22 characters.

Two kinds of check do not apply the length, and use `media_id_has_safe_characters`:

* `restore_pending_media_uploads` judges rows that are stored already, and a row it left out would never be swept.
* An administrator's actions (`validate_local_media_admin_action` for quarantine, release and removal, and
  `admin_quarantine_policy`) must work on any stored item. An administrator's policy rule or review of a media ID stays
  unlimited too (ADR-0914).

A download or thumbnail of a media ID over the limit is refused by the route, before anything is asked of another server.

### Negative Consequences

* Media of a server that mints IDs over 255 bytes cannot be fetched.
* An item stored under a longer ID by an earlier version can no longer be downloaded; an administrator can still
  remove it.

## Pros and Cons of the Options

### No limit

* Bad, because the caller decides how large each stored row is.

### A limit per route

* Bad, because a route added later has none, and the storage boundary stays open.
