Fixed

- Health-check probes of a cold session node now inherit the node's detour binding on the throwaway probe runtime, so session warm-up dials through the front instead of direct and no longer marks detour-only nodes dead.
