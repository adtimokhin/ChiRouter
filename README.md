# chirouter — A Simple IP Router in C

chirouter is a software IP router: a C program that receives raw Ethernet
frames from a simulated network and decides what to do with each one — answer
it, drop it, or forward it toward its destination. It implements the core
logic a real router performs on every packet: **ARP resolution, IP forwarding
with longest-prefix matching, and ICMP messaging**.

The project is based on the UChicago [chirouter assignment](http://chi.cs.uchicago.edu/chirouter/)
(itself derived from Stanford's Simple Router lab), which provides the
scaffolding — networking I/O, data structures, logging, and a test harness.
The routing logic itself (`router.c` and the pending-ARP processing in
`arp.c`) is our implementation.

## How It Works

chirouter does not sit on a real network. Instead:

1. **[Mininet](https://mininet.org/)** simulates a network of hosts, switches,
   and routers inside a Docker container (topologies are defined in
   [topologies/](topologies/)).
2. A **Ryu-based SDN controller** ([controller.py](src/python/chirouter/controller.py))
   intercepts every Ethernet frame that reaches a simulated router and ships
   it over a TCP connection to the chirouter process.
3. The **C router** (running on the host, listening on port 23320) processes
   each frame and sends its responses back through the same connection, where
   the controller injects them into the simulated network.

This split means the router logic can be developed and debugged as an
ordinary C program while still being exercised by real `ping`, `traceroute`,
and `wget` traffic between simulated hosts. One chirouter process can manage
several routers at once (each gets its own `chirouter_ctx_t` context with its
own interfaces, routing table, and ARP cache).

### Processing a frame

Every inbound frame enters through `chirouter_process_ethernet_frame()` in
[router.c](src/c/router.c), which dispatches on the Ethernet type:

**ARP frames → `arp_handler()`**
- *ARP request* for one of the router's IPs: build and send an ARP reply with
  the interface's MAC address.
- *ARP reply*: cache the IP→MAC mapping, then flush any frames that were
  waiting on that resolution — each withheld frame gets its Ethernet
  addresses rewritten and is forwarded out (or answered with ICMP Time
  Exceeded if its TTL has run out).

**IP frames → `ip_handler()`**
- *Addressed to the receiving interface*: reply directly. ICMP Echo Requests
  get an Echo Reply; TCP/UDP gets ICMP Port Unreachable (this is what makes
  `traceroute` terminate correctly); other protocols get ICMP Protocol
  Unreachable; and a TTL of 1 gets ICMP Time Exceeded.
- *Addressed to a different interface of the router*: ICMP Host Unreachable
  (the router does not forward traffic to itself across interfaces).
- *Anything else — forward it*:
  1. Scan the routing table for the **longest-prefix match** against the
     destination IP (a `0.0.0.0` entry acts as the default route).
  2. No match → ICMP Network Unreachable.
  3. Determine the next hop: the route's gateway if it has one, otherwise the
     destination itself.
  4. Look the next hop up in the **ARP cache**. On a hit, decrement the TTL,
     recompute the IP checksum, rewrite the Ethernet header, and send the
     frame out of the route's interface. On a miss, the frame can't be sent
     yet — see below.

**ICMP generation → `icmp_handler()`** builds the outgoing frame for each
message type (Echo Reply, Destination Unreachable, Time Exceeded): it
assembles the Ethernet/IP/ICMP headers, copies in the required payload (the
original IP header + 8 bytes for error messages), computes checksums, and
sends it.

### Pending ARP requests

When the router needs to forward a frame but doesn't know the next hop's MAC
address, it can't just wait — frames keep arriving. Instead ([arp.c](src/c/arp.c)):

- The frame is deep-copied onto a **pending ARP request** for that IP
  (creating the request if it's new), and the router moves on.
- A dedicated **ARP thread** wakes up every second. For each pending request
  it re-broadcasts the ARP request, up to **5 attempts**. After the fifth
  failure it gives up: every withheld frame is answered with ICMP Host
  Unreachable and the request is discarded.
- When an ARP reply does arrive, `arp_handler()` releases the withheld frames
  as described above.
- The same thread also expires ARP cache entries older than **15 seconds**.

The ARP cache and pending-request list are shared between the frame-processing
path and the ARP thread, so both are guarded by a single mutex (`lock_arp`).

## Repository Layout

| Path | Contents |
|------|----------|
| [src/c/router.c](src/c/router.c) | Frame dispatch, ARP/IP/ICMP handlers, forwarding logic |
| [src/c/arp.c](src/c/arp.c) | ARP cache, pending ARP requests, the 1-second ARP thread |
| [src/c/chirouter.h](src/c/chirouter.h) | Core data structures (context, interfaces, routing table, ARP cache) |
| [src/c/protocols/](src/c/protocols/) | Ethernet, ARP, IPv4, and ICMP header definitions |
| [src/c/server.c](src/c/server.c), [src/c/main.c](src/c/main.c) | TCP server that talks to the controller; program entry point |
| [src/python/chirouter/](src/python/chirouter/) | Mininet simulator, Ryu controller, and the pytest test suite |
| [topologies/](topologies/) | Network definitions: `basic.json` (1 router), `2router.json`, `3router.json` |
| [Dockerfile](Dockerfile), [docker/](docker/) | Container image with Mininet, Ryu, and the test/grading scripts |

## Building and Running

The router builds and runs natively; the simulated network runs in Docker.

**1. Build and start the router** (from the repo root):

```bash
cmake -B build && cmake --build build
./build/chirouter -vv        # listens on port 23320; -v/-vv/-vvv controls log verbosity
```

**2. Start the network** in another terminal:

```bash
./run-docker                 # enters the container (pulls borjasotomayor/chirouter)
./run-mininet topologies/basic.json    # inside the container
```

Mininet drops you into its CLI, where you can generate real traffic through
your router:

```
mininet> client1 ping -c 4 server1
mininet> client1 traceroute server1
mininet> client1 wget -q -O - http://server1/
```

## Testing

Inside the container:

```bash
./run-tests    # pytest suite across all three topologies (24 tests)
./run-grade    # scores the results against the assignment rubric
```

The tests connect back to the chirouter process on the host and verify
behavior category by category: ARP request/reply handling, ICMP responses to
the router, IP forwarding, pending-ARP handling and timeouts, and end-to-end
traffic on each topology.

### Current status

20 of 24 tests pass (90.67/100 on the rubric). The four failures are all
traceroute tests on the 2-router and 3-router topologies, where traceroute
reports more hops than expected — a TTL-related edge case in the forwarding
path. Everything else (ARP, ICMP, forwarding, pending-request handling, and
the full basic topology) passes.
