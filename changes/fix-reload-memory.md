Fixed

- A reload releases its retired DNS generation and old outbound registry instead of keeping them alive for several more reloads, and the pool retirement bookkeeping no longer grows without bound.
- Closing a reload race where a wakeup between the check and the wait could strand a retirement supervisor and pin an old generation forever.
