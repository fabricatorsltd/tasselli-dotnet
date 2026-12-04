# RFC NNNN: Title of the change

- Status: Proposed
- Target version: the release you aim for, or "Not scheduled"
- Created: YYYY-MM-DD
- Discussion: a link to the Ideas discussion or issue
- Tracking issue: a link once the RFC is accepted, or "None"
- Supersedes: an RFC number, or "None"
- Superseded by: an RFC number, or "None"

## Summary

One paragraph: what changes, for whom, and in which release.

## Motivation

The problem this solves for applications built on Tasselli. Describe the use
case and what goes wrong without the change. Name the gap in the current
source when there is one.

## Guide-level explanation

How a host developer uses the change, as it would appear in a guide: the
configuration, a short code example and what the user of the application sees.
Introduce new terms here.

## Reference-level explanation

The exact design: public types and members, options with defaults and limits,
validation, error codes, wire members, persistence, test plan and delivery
plan. Cite the files in `src/` that the change touches or builds on.

## Security considerations

Mandatory. The threats the change introduces or removes, and the control for
each one. Cover what an attacker controls (headers, body, addresses, timing),
what happens when a dependency fails (fail open or fail closed), what is
audited, and what an unauthenticated caller can learn.

## Drawbacks

Why this change might not be worth it: cost, complexity, weaker defaults or
new failure modes.

## Rationale and alternatives

Why this design over the alternatives you considered, and what happens if the
change is not made.

## Prior art

Comparable features in other libraries, products or standards, and where this
design differs from them on purpose. Link the sources.

## Unresolved questions

Questions to settle before acceptance or during implementation. Give a
recommendation for each one when you have it.

## Future possibilities

Related work that is out of scope for this RFC.
