# Cleartext URL previews of `http` pages stay, as an owner-agreed exception

* Status: accepted
* Date: 2026-12-22

Technical Story: CASA v2.1.1 requirement 4.1.1, under
[ADR-0879](0879-casa-is-the-security-minimum-and-the-pr-author-checks-every-change-against-it.md) and
[ADR-0892](0892-a-requirement-met-but-for-one-owner-agreed-case-has-the-status-exception.md). Records
[ADR-0213](0213-url-previews-fetch-through-one-ssrf-gate.md)'s cleartext path as exception E4.

## Context and Problem Statement

When `security.media.url_preview_enabled` is `true` (the default is `false`), the server fetches the page a user
names, and the page's `og:image`, for `GET /_matrix/client/v1/media/preview_url`. `gated_fetch` in
`src/homeserver/UrlPreviewService.cpp` accepts `http` as well as `https` on the first hop and on every redirect, and
sets `OutboundRequest::allow_cleartext_http` for an `http` hop. CASA 4.1.1 asks for TLS on every connection, and the
project asks for TLS 1.3 (ADR-0880). ADR-0880 left the cleartext paths for the owner to decide. The other paths are
local or loopback; this one goes to any public host. Is it a gap, or does it stay?

## Decision Drivers

* The server cannot make a third-party site offer TLS. Many links users post are still `http`.
* The server adds no credential to the request: it sends only `Accept`, a fixed `User-Agent` and the URL. The URL
  itself is the user's, and may carry a secret in its path or query, such as a signed link.
* The response is hostile either way. The SSRF gate, the address pin, the size and time limits and the HTML scanner
  apply to `http` exactly as to `https`, and a fetched image is stored like the user's own upload.
* The CASA minimum forbids widening a cleartext path without the owner's agreement (ADR-0879).

## Considered Options

* Refuse `http`: preview `https` pages only, and refuse a redirect to `http`.
* Keep `http` previews and record them as an owner-agreed exception.

## Decision Outcome

Chosen option: "keep `http` previews and record them as an owner-agreed exception", decided by the owner.

* `docs/casa-requirements.md` row 4.1.1 names the path as exception E4, with the risk that remains, and the switch
  table lists `security.media.url_preview_enabled=true` as the setting that turns the path on.
* Nothing in the code changes. `http` stays allowed only for URL previews; no other client-named destination may
  set `allow_cleartext_http` (`docs/security-coding-rules.md`).
* The path may not be widened without the owner's agreement: no credential, cookie or token may be added to a
  preview request, and no other fetch may reuse the cleartext permission.

### Positive Consequences

* Users still get previews of `http` links.
* The exception is visible in the CASA document instead of only in ADR-0213 and ADR-0880.

### Negative Consequences

* Someone on the network path between the server and the site can read which URL the server fetches, and can
  change the page or the image. A forged title, description or image is then shown to the user who asked, and the
  image is stored as that user's media, after the MIME policy, scanner and quarantine.
* An `https` page that redirects to `http` is followed, so the downgrade happens without the user knowing.
* A secret in the URL, in its path or query (a signed or shared link, say), crosses the network in cleartext, on the
  first hop or after a redirect to `http`. The server cannot tell such a URL from any other.

## Pros and Cons of the Options

### Refuse `http`

* Good, because 4.1.1 then holds for previews with no exception.
* Bad, because `http` links get no preview, and a site that redirects to `http` gets none either.

## Links

* Records [ADR-0213](0213-url-previews-fetch-through-one-ssrf-gate.md)'s cleartext path as an exception
* Related: [ADR-0880](0880-tls-1-3-is-the-minimum-on-every-connection.md)
* Related: [ADR-0892](0892-a-requirement-met-but-for-one-owner-agreed-case-has-the-status-exception.md)
