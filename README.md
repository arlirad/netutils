# netutils

Network utilities for [Astia](https://github.com/arlirad/astia).

- `ping` - ICMP echo requests over an `AF_INET`/`SOCK_RAW` socket.
- `traceroute` - ICMP probes with a growing IP TTL; each router that drops
  one answers with time exceeded, so its address is the hop.

Both need an ICMP-capable raw socket, so they run as root.

## Building

The utilities build against the sysroot installed by the Astia `libc`
package:

```sh
ASTIA_SYSROOT=/path/to/sysroot ./build.sh
```

The binaries land in `build/bin`. `ASTIA_ARCH` selects `x86_64` (default) or
`aarch64`, `NETUTILS_PROGRAMS` limits which programs are built.
