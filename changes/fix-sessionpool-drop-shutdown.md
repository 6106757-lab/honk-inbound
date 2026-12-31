Fixed

- Session pools shut themselves down when the last owner drops, so releasing a generation without an explicit retirement no longer panics in-flight dial tasks with `running pool cannot receive shutdown`.
