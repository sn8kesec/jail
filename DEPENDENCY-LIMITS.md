# Dependency limits

The Python 3.12.15 toolbox installs packages from a hash-locked requirements file. The versions of cryptography, h2, msgpack, and tornado that fit the current mitmproxy constraints still match advisories. There is also a generic advisory match for HTTPie.

`pip check` tells you if the installed packages agree about which versions they need. It doesn't check those versions against advisories. Keep the mitmproxy constraints in place. Resolve the lockfile again when compatible upstream versions are available, then check that the tools still work. Those checks can run without calling a model.
