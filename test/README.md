Real dynamically linked ELF binaries to `solder`, and in `libs/` the shared
libraries they were linked against. Those sonames are not expected to be
installed on the host, so `-L test/libs` is required for `solder` to resolve
them:

```sh
./target/release/solder test/md5sum -L test/libs --dry-run
```

Beside each binary, `<name>.test` lists the behaviour a merged copy has to
keep, as bash functions named `test*` that invoke the binary by name. A merge
rewrites its input in place and keeps no backup, so merge a copy of a fixture
rather than the committed one.


`aarch64/` holds `libpages.so.1`, a small aarch64 library the extractor's
aarch64 tests read, and the `libpages.c` it was built from with GCC 15 on an
aarch64 host:

```sh
cc -O2 -fPIC -fno-section-anchors -shared -Wl,-soname,libpages.so.1 \
   -o libpages.so.1 libpages.c
```

`libtls.so.1` is the same for thread-local storage, built from `libtls.c`
(TLS descriptors and a static-TLS offset) and `libtls-trad.c` (the
`__tls_get_addr` module/offset pairs, which need the traditional dialect):

```sh
cc -O2 -fPIC -fno-section-anchors -c libtls.c
cc -O2 -fPIC -fno-section-anchors -mtls-dialect=trad -c libtls-trad.c
cc -shared -Wl,-soname,libtls.so.1 -o libtls.so.1 libtls.o libtls-trad.o
```

`libanchors.so.1` is built with GCC's default section anchors left on, so
that one function reaches several static objects as offsets from the first,
from `libanchors.c`:

```sh
cc -O2 -fPIC -shared -Wl,-soname,libanchors.so.1 -o libanchors.so.1 libanchors.c
```

`libstatics.so.1` has two `static` functions of the same name, one in each of
`libstatics-a.c` and `libstatics-b.c`, and a local and a global `scale`:

```sh
cc -O2 -fPIC -fno-section-anchors -shared -Wl,-soname,libstatics.so.1 \
   -o libstatics.so.1 libstatics-a.c libstatics-b.c
```

`libtextdata.so.1` keeps two constant tables in `.text`, as OpenSSL's aarch64
assembly does: one typed as an object, one marked only by a `$d` mapping
symbol. It is assembled from `libtextdata.S`:

```sh
cc -shared -Wl,-soname,libtextdata.so.1 -o libtextdata.so.1 libtextdata.S
```

`liblabels.so.1` has a function with no size whose loop starts at a plain
label, as OpenSSL's aarch64 MD5 does. It is assembled from `liblabels.S`:

```sh
cc -shared -Wl,-soname,liblabels.so.1 -o liblabels.so.1 liblabels.S
```

`libnoreturn.so.1` calls its own exported `die`, which only ends in `abort`,
through its PLT, and has code only another branch reaches straight after the
call, as systemd's asserts do. It is assembled from `libnoreturn.S`:

```sh
cc -shared -nostdlib -Wl,-soname,libnoreturn.so.1 -o libnoreturn.so.1 \
   libnoreturn.S
```

`libweak.so.1` imports `hook` weak and calls it only once it has checked it
resolved, as zstd does its `ZSTD_trace_*` hooks, and imports `required`
strong. It is built from `libweak.c`:

```sh
cc -O2 -fPIC -fno-section-anchors -shared -Wl,-soname,libweak.so.1 \
   -o libweak.so.1 libweak.c
```

`abspointers` is an executable linked against `libtable.so.1`, keeping
`&table[2]` and `twice` in its own data: the linker leaves an
`R_AARCH64_ABS64` against each symbol (one with an addend of 16), beside the
GLOB_DAT and JUMP_SLOT that reach the same two symbols, as a C++ executable's
typeinfo points into libstdc++'s `__class_type_info` vtable. Built from
`libtable.c` and `abspointers.c`:

```sh
cc -O2 -fPIC -fno-section-anchors -shared -Wl,-soname,libtable.so.1 \
   -o libtable.so.1 libtable.c
cc -O2 -o abspointers abspointers.c -L. -l:libtable.so.1
```
