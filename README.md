# ngbridge

FreeBSD netgraph bridges for jails: create and query `ng_bridge(4)` bridges,
set `ng_bpf(4)` filters from pcap-style expressions, a CNI plugin for podman and
a netavark for the podman network backend of the same name. The classic BPF
programs that `ng_bpf(4)` nodes run are built here too.

The BPF compiler is native Go. Netgraph is driven by executing `ngctl(8)` and
`ifconfig(8)`; a netgraph binding or a native control socket client can replace
that layer later without touching the filter compiler or the command line.

## Status

- pure Go classic BPF compiler (`golang.org/x/net/bpf`), no cgo, no libpcap,
  no tcpdump at runtime; cross-compiles to FreeBSD amd64 and arm64 with
  `CGO_ENABLED=0`
- `ngctl` and `ifconfig` are executed per command
- IPv4 only: IPv6 match criteria are rejected with an error
- no BPF optimizer, so programs are a bit longer than tcpdump's
- the CNI plugin implements `ADD`, `DEL`, `CHECK`, `GC` and `VERSION`, not
  `STATUS`; `hairpinMode` is accepted but not implemented, and `tuning` is
  Linux-only and out of scope (`portmap` works on the result this plugin
  reports)
- the netavark command implements the `bridge` network driver only: `create`
  fills in the parts netavark fills in as well (the bridge interface, a subnet
  out of the configured pools when none was given, the gateways and the address
  driver), `setup` creates the bridge, moves a port into the jail, installs the
  anti-spoofing filters the CNI plugin installs (`isForceGateway` and
  `isRestrictMulticast` are not implemented), sets the addresses and routes
  podman allocated, and enters them in the `cni-nat` pf table that a masquerading
  rule matches, unless the network is internal or names another table with the
  `nat_table` option (an empty value turns masquerading off), publishes the
  `port_mappings` of the request with pf redirection, feeds aardvark-dns the
  names of the container, and `teardown` removes the port again. IPv6 is not
  implemented, and there is no IPAM because podman allocates the addresses
  itself

## Build

```sh
cd ngbridge
go build ./...

go build -o ngbridge .                        # the command, on FreeBSD
go build -o ngbridge-cni ./cmd/ngbridge-cni    # the CNI plugin
go build -o netavark ./cmd/ngbridge-netavark   # the netavark for podman

GOOS=freebsd GOARCH=amd64 CGO_ENABLED=0 go build -ldflags='-s -w' .
GOOS=freebsd GOARCH=amd64 CGO_ENABLED=0 go build -ldflags='-s -w' -o ngbridge-cni ./cmd/ngbridge-cni
GOOS=freebsd GOARCH=amd64 CGO_ENABLED=0 go build -ldflags='-s -w' -o netavark ./cmd/ngbridge-netavark
```

All three binaries are static and cross-compile the same way. `ngbridge-cni` is
what `"type"` names in the CNI configuration, so it goes where the runtime looks
for plugins. The netavark is installed under the name `netavark`, which is what
podman looks for when its network backend is netavark.

## Bridges and ports

```sh
ngbridge bridge list
ngbridge bridge create br0                      # host interface br0, brought up
ngbridge bridge create br1 --iface lan1 --up=false
ngbridge bridge destroy br0

ngbridge port list
ngbridge port list br0
ngbridge port create br0          # next free number above 100
ngbridge port create br0 105      # that number, or fail if taken
ngbridge port destroy br0 3
ngbridge port destroy br0 105 --force   # succeed when the port is already gone

ngbridge filter list
ngbridge filter list br0
ngbridge filter list br0 105
```

A bridge is a `bridge` node named after the bridge plus an `eiface` node named
`<bridge>-if` whose host interface carries the bridge name. A port is an
`eiface` node connected to the bridge through `linkN`, where `N` may be as large
as 999999999 so that a jail id can be used as one; `port create` takes one past
the highest port in use and never a number at or below 100, which is left to
whoever numbers its own ports there (vm-bhyve starts at `link0`). A created port
keeps the name the kernel assigns (`ngethN`) and is left down, ready for
`ifconfig <iface> vnet <jid>`. Port `0` is the host interface and is refused.
`--force` turns "already gone" into success, which is what a repeated CNI `DEL`
looks like.

Discovery goes through `ngctl list` and `ngctl show`, so bridges and ports
created by other tools show up as long as they follow the same `link0` host
interface convention. The interface column is only filled in when the interface
belongs to the network stack `ngbridge` runs in.

Bridges are listed by name, ports by bridge and then by port number:

```
NAME  ID        PORTS  PEER    PEER_ID   INTERFACE  FILTER   FILTER_ID
br0   00000002  1      br0-if  00000001  br0        -        -
br1   00000006  0      ngeth0  00000004  -          bpfhost  00000005
```

```
BRIDGE  PORT  PEER    PEER_ID   INTERFACE  FILTER     FILTER_ID
br0     2     jail0   00000005  -          -          -
br0     3     ngeth0  00000007  ngeth0     bpfngeth3  00000009
```

## Filters

```sh
ngbridge filter set br0 105 --in 'ip src host 10.88.0.23' --out 'ip dst host 10.88.0.23'
ngbridge filter del br0 105
ngbridge filter del br0 105 --force     # succeed when there is no filter
```

`filter set` puts an `ng_bpf` node in front of the port:

```
bridge0:  bridge0 --link2-- [member] ng_bpf [bridge] --link2-- device
                                 |
                               debug
```

`--in` filters what arrives from the port, `--out` what goes out to it. A frame
that is not accepted goes to the `debug` hook instead of being dropped, which
leaves a place to attach a dump later. A direction without an expression
accepts every frame. The node is named `bpf<device node name>`. A port that
already has a filter is reconfigured in place, and a `filter set` that fails
puts the port back as it was. Port `0`, the host interface, is not filtered.

`filter list` prints the decompiled programs, and the expressions it prints are
accepted by `filter set` again:

```
BRIDGE   PORT  FILTER     FILTER_ID  HOOK    PEER     PEER_ID   IFMATCH  IFNOTMATCH  INSNS  EXPRESSION
bridge0  106   bpfngeth1  00000005   bridge  bridge0  00000002  member   debug       26     ip dst host 10.88.0.23
bridge0  106   bpfngeth1  00000005   member  ngeth1   00000004  bridge   debug       26     ip src host 10.88.0.23
```

### Filter expressions

Expressions are the subset of pcap-filter(7) that `internal/cbpf` compiles:

- `ip`, `arp`, `rarp`, `ip multicast`, `ether broadcast`, `ether multicast`,
  and `broadcast` and `multicast` alone for the ethernet ones
- `[ip|arp|rarp] [src|dst] host <ipv4>`, `[src|dst] host <ipv4>` and
  `host <ipv4>` for IPv4, ARP and RARP frames alike, as in libpcap
- `[ip|arp|rarp] [src|dst] net <cidr>` and `[src|dst] net <cidr>`
- `[ether] [src|dst] host <mac>`
- `and`, `or`, `not`, `&&`, `||`, `!` and parentheses
- `len >= 0` for every frame and `len < 0` for none, the two spellings
  `filter list` uses; other length comparisons are refused

Everything else libpcap understands, `port`, `tcp`, `udp`, `proto`, `vlan` and
the like, is rejected with an error naming the keyword. The tests run every one
of these forms through `tcpdump -ddd` and check that both programs accept the
same frames.

## Output

Tables by default, `--json` for the same rows as JSON objects:

```sh
ngbridge --json port list br0
```

```json
[
  {
    "bridge": "br0",
    "port": "105",
    "peer": "ngeth1",
    "peer_id": "00000004",
    "interface": "ngeth1",
    "filter": "bpfngeth3",
    "filter_id": "00000005"
  }
]
```

`bridge create` and `port create` print a single object, `filter list` and
`filter set` print one object per hook, and the destroy commands print nothing.

## CNI plugin

`cmd/ngbridge-cni` is the CNI plugin that gives a jail its port. It is built
from the same packages as the command but calls them in process, so no table has
to be parsed and one binary does the whole job. A ready-to-use network
configuration is in `etc/bridge0.conflist`:

```json
{
  "cniVersion": "1.0.0",
  "name": "bridge0",
  "plugins": [
    {
      "type": "ngbridge-cni",
      "bridge": "bridge0",
      "capabilities": {
        "mac": true
      },
      "isGateway": true,
      "ipam": {
        "type": "host-local",
        "routes": [{ "dst": "0.0.0.0/0" }],
        "ranges": [[{
          "subnet": "10.89.0.0/16",
          "rangeStart": "10.89.0.21",
          "rangeEnd": "10.89.0.199",
          "gateway": "10.89.0.1"
        }]]
      }
    }
  ]
}
```

It is a main plugin: it creates the port, attaches it to the bridge, moves it
into the jail, configures it there and reports it, so it replaces the `bridge`
plugin in a chain. `CNI_CONTAINERID` is the jail name, which
`ifconfig -j` and `vnet` accept, and `CNI_IFNAME` the name the interface gets
inside the jail.

### What the specification asks for

| part of the specification | state |
| --- | --- |
| `ADD`, `DEL`, `CHECK`, `GC`, `VERSION` | implemented |
| `STATUS` | not implemented, answered with `unknown CNI_COMMAND` |
| result versions | `0.4.0`, `1.0.0` and `1.1.0`, converted to the version the configuration asks for |
| `interfaces`, `ips`, `routes`, `dns` | implemented; `dns` is passed on from the IPAM result |
| `prevResult` | not read, a main plugin produces the result other plugins chain on |
| `CHECK` | verifies the state, the port and the filters and asks the IPAM plugin; the addresses of a `prevResult` are not compared |
| capability `mac` | implemented, taken from `runtimeConfig.mac` |
| capability `ips` | rejected, a container gets one address per network |
| capability `portMappings` | not declared, port forwarding is the job of the `portmap` plugin, which chains on the result |
| capability `aliases` | not declared, there is no DNS plugin on FreeBSD |
| `CNI_ARGS` `MAC` | read, the older form of the `mac` capability |
| `CNI_ARGS` `IP` | not read here; `CNI_ARGS` is passed to the IPAM plugin unchanged |
| error object | printed with a code for every failure |
| IPv6 | not implemented |

### Configuration keys

The keys the bridge plugin of the freebsd plugins accepts come first, then the
ones this plugin adds.

| key | state |
| --- | --- |
| `bridge` | required, the netgraph bridge; its host interface carries the gateway |
| `mtu` | MTU of the container interface, the bridge's when unset |
| `isGateway` | put the gateway of the IPAM result on the bridge interface, so a container default route can resolve it. Unset, as podman writes it for an internal network, the bridge carries no address |
| `isDefaultGateway` | implies `isGateway` and adds a default route through the gateway when the IPAM result names none |
| `ipMasq` | enter the container address in the pf table a masquerading rule matches; the rule itself is not created here |
| `hairpinMode` | accepted and ignored, netgraph has no hairpin mode |
| `vlan` | rejected, tagged bridges are not implemented |
| `forceAddress` | not read |
| `promiscMode` | not read |
| `macspoofchk` | not read, the port filters reject spoofing |
| `enabledad` | not read, IPv6 is not implemented |
| `args.cni.mac` | not read, the `mac` capability is the channel for a per container address |
| `runtimeConfig.mac` | read for the `mac` capability |
| `ipam` | the IPAM plugin, executed for `ADD`, `DEL` and `CHECK`, its result handed on |
| `cni.dev/valid-attachments` | the attachments a `GC` invocation names as still valid |
| `natTable` | added: the pf table `ipMasq` enters addresses in, `cni-nat` when unset |
| `isForceGateway` | added: the addresses get a `/32` prefix with explicit routes, and the filters only allow the gateway |
| `isRestrictMulticast` | added: multicast is limited to the multicast routes of the IPAM result |

podman writes only what its own writers know: `--interface-name` becomes
`bridge`, `--internal` becomes `isGateway: false` with `ipMasq: false`, and
`--opt mtu=` and `--opt vlan=` are the only driver options it forwards, since
everything else is rejected as an unsupported network option. The three added
keys therefore need a hand-written conflist, or the netavark backend, where
unknown `--opt` values survive as network options.

### Beyond the specification

- the container side is configured here, since nothing else does it on FreeBSD:
  address, routes, rename, MTU and up inside the jail. The address is the one the
  IPAM plugin hands out, or, when there is none, the one the interface already
  carries; a configuration cannot name one, since it is shared by the containers
  of the network
- without an `ipam` section the plugin falls back to two passes: the first `ADD`
  filters the MAC, a second one after the address is on the interface upgrades
  the filters and reports it
- the container MAC is the `mac` of the `runtimeConfig` the runtime passes for
  the `mac` capability, else the `MAC` it passes in `CNI_ARGS` (which is what
  `podman run --network name:mac=…` uses), else one derived from `name` and the
  container id, so it is known before the interface exists
- the port is filtered in both directions against spoofing, in two stages: MAC
  only before an address is known, MAC and address afterwards. Rejected frames
  go to the `debug` hook. `isForceGateway` and `isRestrictMulticast` change the
  addresses and the filters accordingly
- what the plugin did is recorded in the atomically written
  `/var/run/cni-ngbridge/<network>/<container>-<ifname>.json`, which `DEL` and
  `CHECK` read; `GC` removes what a `GC` invocation does not name as still valid
- `NGBRIDGE_CNI_STATE_DIR`, `NGBRIDGE_NGCTL`, `NGBRIDGE_IFCONFIG` and `CNI_PATH`
  move the state, the two binaries and the IPAM plugin, which the tests use

## netavark

`cmd/ngbridge-netavark` is the netavark podman runs for its network backend of
that name. It implements the `bridge` driver on netgraph bridges: `create`
answers the network podman creates, `setup` connects a jail to one network of
the request, `teardown` removes it again, and `update` changes the resolvers of
a network. What it does not know keeps the request from succeeding: a driver
other than `bridge` and an address that is not in a subnet of the network are
refused.

### Names

A network with `dns_enabled` resolves the names of its containers through
aardvark-dns, which this command starts and feeds. The status block names the
gateways of the network as the resolvers of the container and `dns.podman` as
its search domain, which is what podman writes into the resolver configuration
of the jail.

The server reads one config file per network from the `aardvark-dns` directory
of the run directory, so a setup writes the entry of the container into it:

```
10.88.0.1
c0ffee 10.88.0.2  web,www
```

The first line holds the addresses aardvark-dns binds, which are the gateways of
the network, followed by the resolvers the network forwards to when it names
any of its own. A container line holds its id, its addresses, the names it
answers to (the name of the container and the aliases the network gives it)
and, when the request names resolvers for the container, them as well. The file
of an internal network ends in `%int`, which the server serves but does not
forward to a resolver for.

The writes are serialised by `aardvark.lock`, and a file is written next to its
directory and renamed, so the server reads either the old one or the new one. A
running server is told to read its configuration again with SIGHUP, and started
when it does not run:

```
aardvark-dns --config /var/run/containers/networks/aardvark-dns -p 53 run
```

The port is what podman passes as `NETAVARK_DNS_PORT`, 53 when it passes none.
The pid is the one the server wrote into `aardvark.pid`, and the pid file of a
server that is gone is replaced by a new one. A teardown takes the entries out
before it removes the interfaces, and removes a config file no container is
left in. `update` replaces the resolvers of a network, which is what
`podman network update --dns` changes.

The binary is the one podman passes with `--aardvark-binary`, which it looks for
in its helper directories (`/usr/local/bin` on FreeBSD, where the port installs
it), or `/usr/local/bin/aardvark-dns` when the flag is absent. When podman
passes an empty path or the binary is not there, nothing is written and the
status block names no resolver, so a container keeps the resolver configuration
of the host instead of being pointed at a server that does not answer. netavark
names the gateways regardless, which leaves a container that cannot resolve
anything.

What is not served:

- the IPv6 column of an entry stays empty, IPv6 is not implemented
- a container name or alias with a space, a comma or a line break is left out,
  because aardvark-dns cannot carry it in its config file
- a network without a gateway names no resolver and serves no names, since the
  server would have no address to bind
- an `update` of a network that has no config file does nothing, which is what
  a network without a running container has

### Ports

`port_mappings` are published with pf, in one anchor per network and container.
The anchor point is the network's `nat_anchor` option, `cni-rdr` when it names
none, which is also the point the portmap plugin of the CNI plugins writes to;
a network that names the empty anchor point publishes nothing. The option is
part of the network definition, in
`/usr/local/etc/containers/networks/<name>.json`, since podman refuses a bridge
option it does not know on the command line.

Below the anchor point, `ngb_` and a hash of the network and the container id
name the anchor of one container: the prefix so that the two can be told apart,
and the hash because pf keeps an anchor path in 64 bytes and the id of a
container alone takes 64. For every port of every mapping, for every protocol of
it, the anchor holds a redirection and the translations that go with it:

```
rdr inet proto tcp from any to self port 8080 -> 10.88.0.2 port 80
nat on podman0 inet proto tcp from (podman0:network) to 10.88.0.2 port 80 -> (podman0)
nat on podman0 inet proto tcp from (lo0) to 10.88.0.2 port 80 -> (podman0)
```

The `rdr` rule sends the connection into the jail. It only redirects, so the
filter rules of the host still see the translated connection and decide whether
it gets through. Its destination is `self`, the addresses of the host, which is
what a published port is reachable on; a mapping with a `host_ip` names that
address instead. `self` is expanded into one rule per host address when the
anchor is loaded, so an address the host gains later is only covered once the
network is set up again. `any` would also take connections that only cross the
host, and with them the traffic a container sends to another address on a port
that happens to be published, which is why the portmap plugin of the CNI
plugins restricts it the same way.

The first `nat` rule is what makes the published port work for the other
containers of the bridge: they reach it through the bridge, and the container
would answer them directly, from an address they do not expect. pf has to see
the answer, so the redirected traffic is translated again on its way out of the
bridge, which is what the documented pf reflection setup does. Its source is
`(podman0:network)`, the network attached to the bridge, rather than the prefix
of the container address: the containers that may reach the port are the ones
of the bridge, and the rule follows the bridge when its addresses change.

The second `nat` rule is for the host itself, when it connects to a published
port on its loopback: the jail would answer an address that is its own there, so
the source is translated to the bridge as well. pf only sees a connection from
the host to itself with `net.pf.filter_local` set, which FreeBSD 13.3 and later
know and which has to be set, in the network stack the container lives in,
before pf is enabled (`sysctl net.pf.filter_local=1`, then restart pf, with
`pf_load="YES"` in `loader.conf` so the module is there early), and without a
`set skip on lo0`, which skips all pf processing on the loopback.

`pf.conf` has to evaluate the anchor for both kinds of translation:

```
rdr-anchor "cni-rdr/*"
nat-anchor "cni-rdr/*"
```

The rules are loaded with `pfctl -a <anchor> -f -` and taken out again with
`pfctl -a <anchor> -F nat`, which clears the translation rulesets the anchor
holds. `-F all` would also clear the anchor's tables, which nothing puts there and
which not every kernel serves, and a `pf.conf` reload that flushed the anchor is
not an error, which pfctl reports as a missing anchor.

What is not published:

- nothing of an internal network, which is what netavark does as well: nothing
  outside its containers can reach them
- `sctp`, refused with an error, because pf does not translate sctp ports
- a mapping whose `host_ip` is IPv6, skipped the way netavark skips the other
  address family, since IPv6 is not implemented
- `127.0.0.1` inside the jail is the jail's own loopback, so the published port
  is not there; on the host it is, once `net.pf.filter_local` is set
- two containers that publish the same host port are not diagnosed. podman is
  what allocates the host ports and refuses the second container, and when two
  rules for one port do exist, pf translates into one of them
- a redirect does not pass the traffic: the filter rules of the host still see
  the translated connection and decide. A `pf.conf` without `block` rules needs
  nothing, one that blocks needs a `pass` rule for the published port

## Layout

- `internal/cbpf`: filters, `Parse` (pcap filter expressions), code generation,
  `Program` (disassembly, bytes, `ngctl` ASCII form, decompilation) and
  `HookProgram` (parsing `getprogram` replies)
- `internal/ngctl`: `ngctl` invocation, `Script` (several commands in one
  process through `-f -`) and output parsing
- `internal/bridge`: bridges and ports on top of `ngctl`
- `internal/cni`: the CNI plugin, its state files and its environment handling
- `internal/netavark`: the netavark command, its state files, the pf rules of
the published ports and the aardvark-dns config files
- `internal/ngsim`: simulated netgraph used by the tests and by `--dry-run`
- `main.go`: command line, output formats
- `cmd/ngbridge-cni`: the CNI plugin binary, see `etc/bridge0.conflist`
- `cmd/ngbridge-netavark`: the netavark binary

## Tests

```sh
go test ./...
```

`internal/cbpf` compares compiled programs against libpcap through `tcpdump
-ddd` for every expression form `filter set` accepts, and the bridge and CNI
tests run against `internal/ngsim`. `--dry-run` seeds that simulation from the
live netgraph, prints every command it would run and applies it to the
simulation only, leaving the live system alone.
