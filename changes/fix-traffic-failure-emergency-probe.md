Fixed

- Real-traffic failures no longer mark a node dead on their own: they trigger the existing emergency health probe (2s cooldown, node-deduplicated) whose probe threshold decides liveness, so a burst of failed flows to one blocked target cannot eject a healthy node.
- Dial-failure strike demotion coalesces failures within a 2-second window, so a same-millisecond burst of concurrent dial failures counts once and cannot instantly demote a node.
