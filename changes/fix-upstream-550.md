Changed

- Bootstrap DNS UDP queries are retransmitted 400ms and 1.2s after the initial send when no matching response has arrived, so one lost datagram no longer stalls proxy-server resolution for the full query timeout.
