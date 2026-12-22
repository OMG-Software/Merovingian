<!--
The headings are the ones AGENTS.md "Pull Requests" requires. Keep each section brief.
The CASA rules are in docs/casa-requirements.md, section "The CASA minimum".
-->

## Summary

<!-- A short summary of the change. -->

## What changed

-

## Why it changed

## CASA requirements this touches

<!--
Name each CASA requirement in docs/casa-requirements.md that this change touches, by its CASA number, and say how
it still holds. If it touches none, say why. A pull request that names no requirements is sent back.
"Security" changes are not the only ones that count: a feature, a refactor, a dependency bump, a build or CI change
or a doc change can weaken a control.
-->

| CASA | How it still holds |
|---|---|
| | |

<!--
Only if the change erodes a control with the owner's agreement (rule 3): who agreed, when, which requirements it
affects and the reason. Record the same in each affected row of docs/casa-requirements.md. Otherwise delete this.
-->

Owner-agreed exception: none.

## CI tests

### Updated

-

### New

-

## Author's check

- [ ] Before raising this pull request, I checked the change against `docs/casa-requirements.md`. It lowers no
  requirement's status (a correction of a wrong status to Gap is a found gap, not erosion), adds or widens no
  owner-agreed exception, removes or weakens no
  code or test named as evidence, widens no "Not applicable" reason or makes one untrue, adds no switch, build option
  or environment variable that turns a control off or loosens it, and loosens none of the project's own security
  rules. If it does any of these, the owner agreed beforehand, and the agreement and its reason are recorded above
  and in each affected row. Every requirement it affects is updated in `docs/casa-requirements.md` in this pull
  request.
