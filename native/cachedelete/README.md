# CacheDelete research probe

Experimental, ordinary-user only, build 26B118. Resolves two symbols from the
fixed Apple framework path. Does not invoke either export, query storage or
request a purge. Loading a framework can run its initializers; symbol presence
does not establish ABI compatibility or absence of side effects.

Reference: MacSpace commit b222fdde50d1b0e6ef62cf9ce0c0d246433d921a,
Platform/CacheDelete/CacheDelete.swift. See research/upstream/README.md.

Run from repository root, without sudo:

```sh
/bin/bash test-cachedelete-probe.sh
```

Exit 2 means unsupported build or missing symbols; no cleanup is authorized.
