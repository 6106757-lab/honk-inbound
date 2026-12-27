Fixed

- A node death in one liveness domain no longer tears down the other domain's flows: a TCP probe failure clears only tracked TCP rows and leaves the UDP pool running, and a UDP probe failure clears only the UDP pool.
