# A hierarchy request parses 1 MiB, and its token names a place in the tree

* Status: accepted
* Date: 2026-12-22

Technical Story: security audit, resource-exhaustion.space-hierarchy.state-read-without-a-byte-budget and
resource-exhaustion.space-hierarchy.allow-list-read-once-per-entry

## Context and Problem Statement

[ADR-0345](0345-hierarchy-and-threads-reads-are-bounded-by-the-page-and-a-visit-budget.md) bounds the rooms a
`GET /hierarchy` request looks at, not the bytes it reads. Each `m.space.child` event was parsed twice, its whole content
kept, and all of them put in the answer, with `runtime.mutex` held. A parsed event of 62 KB can take 2.4 MB, so 200 such
links took about 470 MiB for one request, and a few requests ended the process. The federation answer had no limit at
all. To judge a `restricted` room, every entry of the `allow` list cost one parse of the user's member event in the room it
names, repeats included.

How much may one request read, and how does a client or a peer learn of the rest?

## Decision Drivers

* The spec lets a server cap a page ("impose a maximum value to avoid resource exhaustion") and gives `next_batch` to the
  client endpoint. It gives no pages to the federation endpoint.
* A budget for each request is of no use if each page reads the rooms of the pages before it again, as the offset token
  made it do: past some room, the budget would end before the page began.
* `children_state` holds stripped state events, whose `content` is the event's content (Client-Server API, "Stripped
  state"), so unknown keys of a link may not be dropped.

## Considered Options

* One byte budget for a request, and a token that names a place in the tree
* One byte budget, and the walk kept in server memory between pages
* One byte budget, and the offset token
* One byte budget, and a token that names links by their room ID
* Keep only `via`, `suggested` and `order` of a local link

## Decision Outcome

Chosen option: the first.

### What a request reads

* A request parses at most `max_hierarchy_state_bytes` (1 MiB) of stored events and remote answers. Each is charged at its
  size before it is parsed. This holds for `/hierarchy`, `/room_summary` and the federation answer.
* A parsed event lives only while it is read. What is kept is the text of the answer, so 1 MiB read is about 1 MiB kept.
  Never put a parsed `content` into the answer.
* One read of a request, and only one, may cost more than is left of the budget: a stored event or an answer of another
  server. It is open to the first step of a page only. What that step still cannot pay for is left out: a field of the
  summary, a link, or a room whose access cannot be decided. So each page gets past the place it starts at.
* Each state row looked at for the links of a space costs one byte, and a request looks at the rows of a space once, or twice
  when its list came over several pages. Keys that are no room ID are otherwise free, and a space can have any number of them.
* The rooms a join rule names never overdraw it. They are judged from the first `max_restricted_join_conditions` (32)
  entries, as a join is ([ADR-0185](0185-a-resident-authorises-restricted-joins-only-after-checking-the-allow-conditions.md)),
  each room once for a request until the runtime lock may have been given back. One that cannot be paid for counts as not
  met.
* Membership still comes from the current state's `m.room.member` event, not from the `memberships` table. A row there may be
  newer than the state (a federated leave or an invite recorded before its event,
  [ADR-0149](0149-membership-rows-commit-with-their-event-and-are-reconciled-at-startup.md)). For a peer the table only
  decides which of its users are read first.
* An answer of another server is asked for with a cap of 2 MiB. It is charged and parsed with the runtime lock released, and
  only text of it is kept, so its tree is gone before the next one is asked for. It cannot use up the last 128 KiB of the
  budget: whether the user meets the access rule in the answer still has to be read.

### What a client gets

* When the budget is used up the page ends, with a `next_batch`. It may be short, or empty. It ends the same way when a room
  needs another server and the 16 requests or the deadline of ADR-0260 are used up. Such a room is not absent.
* The token holds the spaces from the root down to where the walk stands, each with the place of its next link; the room to look
  at first, if its link was read; the number of rooms looked at so far (for the 4,096 of ADR-0345, which counts over all
  pages); and an 8-byte digest of each space listed, at most 128. A page reads nothing of the pages before it. The digests
  keep a space from being entered on two pages. A room that is not a space can be listed on two pages when two spaces link
  to it, which the spec allows ("a given child room might appear multiple times").
* The place of a link is a number, not a room ID. The link there may not have been read, and a removed link (no `via`) or one the
  filter leaves out must not tell the user where it leads.
* The token also holds, for each place, at most three servers to ask. A page that starts deep in remote spaces so asks for the
  room it starts at, and not for every space above it. The one above is asked for when the walk goes on in it. A user can
  already name any server with the `via` of `GET /room_summary`, so these add no reach. The server that described the
  room comes first: the `via` of the link may name no server that answers.
* The token is at most 7,000 bytes long, as a client sends it, because a request line may have 8,192. Other servers choose the
  names in it, so it gives up what is needed least until it fits: the digests, oldest first; all servers of a place but the
  first; and in the end the innermost place, whose rooms are then not listed. Without that, one hostile space would make
  every room after it unreachable.
* The token is not signed. A user can write any place, so each space whose links are read through a token is judged for the
  user first, as if they had asked for that space, and a room that is not a space has no links.
* Paging always ends. The first step of a page never waits for the next page, and each later step stands further on in the
  tree than the token the page came with.
* Only a list that does not fit a page of its own is given in parts: a space reached later in a page closes that page before it.
  A space with more links than the budget or `max_hierarchy_links_per_chunk` (1,024) allows is listed on several pages,
  each with the next part of its `children_state`. Its children follow after the last part.

### What a peer gets

* The links of the requested room come first, the smallest event first, then the children with what is left. So large
  links cannot push ordinary ones out: 1 MiB is some 2,000 ordinary links.
* A child the budget does not reach is left out of `children` and is not in `inaccessible_children`. The spec tells a peer
  not to ask again for a room listed there; a room in neither list is one the server gave no details on, and the peer still has
  its link and can ask for it.
* A child space whose links were not all read has no `children_state`. The spec's child chunk has no such field, and a
  server that needs the links asks for that space itself, as this one does
  ([ADR-0260](0260-a-remote-space-hierarchy-answer-is-untrusted-and-runs-under-the-outbound-budget.md)).
* When the requested room's own links do not all fit, `children_state` is cut and nothing says so. The field is required and
  the spec has no sign for this. A 404 or an error would hide the whole space instead of its largest links.

### Negative Consequences

* A token of an earlier version is answered `400 M_INVALID_PARAM`; the client starts again.
* A page of `limit=1000` ordinary rooms ends after some 300.
* A federation answer describes some 200 to 300 ordinary children. The peer asks for the others one by one.
* A state change between two pages can list a room twice or skip one that moved, as with an offset. The same holds when
  another server gives the links of a space in a new order.
* An operator who sets `server.http.max_start_line_bytes` below its default of 8,192 can make a long token too long to send.
* An answer larger than what is left of the budget is asked for twice: once by the page that cannot read it, and once by the
  next, which can.
* A space with more links than one page reads is on several pages, each time with a part of its `children_state`. A
  client that keeps only the last chunk for a `room_id` misses links. The specification does not say how to join them.

## Pros and Cons of the Options

### The walk kept in server memory

* Good, because no room is listed twice and the token is short.
* Bad, because it is state for each client that needs its own limits and expiry, and is lost at a restart.

### The offset token

* Bad, because a page would read all rooms before it, so the rooms past the first budget could never be reached.

### A token that names links by their room ID, and asks again for the spaces above

This was the first form of this change. It is rejected.

* Good, because a link that moved is found again.
* Bad, because the ID of a removed link reached a user who could not know it.
* Bad, because a page inside nested remote spaces read an answer of up to 2 MiB for each of them: 17.6 MB for one request, and
  with answers of 1.9 MB paging did not get past the first of them.

### Keep only the known keys of a link

* Bad, because it changes the content of a state event the server reports, and saves nothing that reading one event at a time
  does not.

## Links

* Refines [ADR-0345](0345-hierarchy-and-threads-reads-are-bounded-by-the-page-and-a-visit-budget.md)
* Refines [ADR-0260](0260-a-remote-space-hierarchy-answer-is-untrusted-and-runs-under-the-outbound-budget.md)
