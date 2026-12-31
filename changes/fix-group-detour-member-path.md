Fixed

- A group's `detour:` now applies only to flows whose own selection path passes through the group that names it. A member group's front no longer attaches itself to the sibling members of a group that merely references it, so one member group's unreachable front can no longer fail (and, through dial-failure accounting, mark dead) nodes selected from another member group.
- Manual group probes, the periodic fronted-group refresh, and the clash delay tests measure each member through the front on that member's own path instead of one front shared by the whole group.
