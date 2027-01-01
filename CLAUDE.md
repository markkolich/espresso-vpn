# CLAUDE.md

This file provides guidance to Claude Code when working with this repository.

## Project Overview

Espresso: a userspace IKEv2 VPN server for the iOS/macOS built-in VPN client. Java 25, Curacao 9.1.0 on
Jetty 12 (EE11), Netty 4.2 for all VPN I/O, single fat JAR, with Curacao's usual bootstrap and the build
from kolich-parent. IKEv2, ESP and egress networking all run in userspace; there is deliberately no
kernel IPsec (XFRM), TUN device or NAT rules.

## Build & Run Commands

```bash
mvn clean package                 # → dist/espresso-vpn-0.1-runnable.jar (runs tests, checkstyle, PMD, Vite build)
mvn test                          # end-to-end tests boot the full stack on ephemeral ports
mvn test -Dtest=TunnelEndToEndTest
mvn test -Dskip.installnodenpm -Dskip.npm   # backend only, no front end build
java -Dconfig.file=~/.config/espresso-vpn/espresso-dev.conf -jar dist/espresso-vpn-0.1-runnable.jar
curl -u foobar http://localhost:8080/espresso/api/v1/sas   # as a user in espresso.api.users
java -cp dist/espresso-vpn-0.1-runnable.jar tools/HashPassword.java   # bcrypt hash for espresso.api.users
cd src/main/webapp && PATH="$PWD/node:$PATH" npm run dev   # Vite dev server (HMR) on :5173
```

Performance: `perf/run.sh [JAR ...]` measures built JARs in a Linux container (Docker, `--network none`,
4 CPUs, 4 GiB), the first as the baseline: IKE logins a second, ping to the gateway, and download
throughput for one device and for four at once (with no JARs, `dist/`'s). The test is
`src/test/java/espresso/perf/ThroughputPerfTest` (with its `Perf*` helpers): each JAR runs as its own
process with the service unit's JVM flags and `perf/espresso-perf.conf`, driven by the end-to-end
tests' userspace IKE and TCP clients, after a warm-up pass and over two interleaved passes. Every build
compiles and checks it, but surefire runs `*PerfTest` only with `-Pperf`, which `perf/run.sh` passes.
`PERF_MAX_REGRESSION=0.25` fails the run if a later JAR is over 25% worse on a login or throughput
metric (the pings only report); the report
(`report.md`, `report.json`, each JAR's log) goes to `target/perf/`. Throughput varies about 5% from
run to run, the ping 99th percentile about 20%: compare JARs within one run, never across runs.

With the dev server running, start Espresso with `-Despresso.vite.dev-server=http://localhost:5173` and
the pages load from it with hot module replacement.

IntelliJ run configurations are shared in `.run/`: `espresso-dev (localhost:8080)` and `All in espresso-vpn`.

## Architecture

- `Application` builds Jetty with curacao-jetty12-server's `CuracaoJettyServer.Builder` (context
  `/espresso`); Curacao then builds every `@Component` under the `espresso` boot-package.
- `components/vpn/VpnServer` owns everything VPN: one single-threaded Netty loop (`engine/loop/NettyLoop`), the
  UDP 500/4500 channels, `IkeResponder`, ESP via `ChildSa`, and `NetStack`; its parts are `VpnDatapath`
  (sockets and the packet path, counted in `DatapathCounters`), `CryptoThread`, `DatagramHandler`, `EngineSettings` and
  `StateKeeper`. Sockets bind in the
  constructor; everything shuts down in `CuracaoComponent.destroy()`. **All VPN state is confined to
  that one loop thread** — no locks anywhere; other threads (the HTTP API) read state through
  `NettyLoop.call(...)` or `LongAdder` counters. The one exception is `network.threads` > 1:
  `CryptoThread`s run `ChildSa.seal`/`open`, each Child SA pinned to one by its inbound SPI
  (so the sequence counter, replay window, ciphers and scratch buffer have a single thread), with
  work and results crossing in one batch per loop iteration. ChildSa's traffic counters are volatile
  for the status API. A second surefire execution (`crypto-threads`) reruns the tunnel tests with 3.
- `NettyLoop` picks the transport: epoll on 64-bit Linux (`network.transport = "auto"`), else NIO.
  Create channels with its `getDatagramChannel()`/`getSocketChannel()`, never a `Nio*Channel` class.
  Listen to a bootstrap's `connect`/`bind` future only through `NettyLoop.onLoop` (`FlowManager.onLoop`):
  when the socket can't be created (out of file descriptors), Netty fails the future on its global
  executor's thread and runs plain listeners there, off the loop (sealing ESP there could reuse a GCM
  nonce). `NettyLoopTest.runsListenersOnTheLoopEvenWhenTheSocketCannotBeCreated` tests the helper
  only: no test fails if `TcpFlow.connect` or `UdpFlow.open` goes back to `addListener`.
  Upstream TCP writes go through `engine/loop/BatchedFlush`, which flushes once after the current
  task (one `writev` under epoll); Netty fails every write still queued on `shutdownOutput()`/`close()`,
  flushed or not, so `flushNow()` isn't enough: `TcpReceiver` shuts the output for a device's FIN
  only once an empty write queued behind its data completes, and a finished flow's close waits
  for `TcpReceiver.isWritten()`. Shut at once, an upload's last megabyte (what the kernel's send
  buffer couldn't take), already acknowledged to the device, was thrown away and the server saw a
  clean end. The UDP 500/4500 sockets send through
  `engine/loop/DatagramBatcher`: a task's datagrams go in one `sendmmsg`, runs of equal-size
  datagrams to one address as UDP GSO (`SegmentedDatagramPacket`, at most 64 and 65,000 bytes,
  only datagrams that fit a 1500-byte frame). The kernel refuses a whole run (`EMSGSIZE`, or
  `EINVAL` on older kernels: `DatagramBatcher.GSO_REFUSALS`) once it has learned a path MTU below the segment size, though it sends the same datagrams singly, in fragments:
  a refused run is sent again singly and its address gets no runs for a minute
  (`DatagramBatcherTest.sendsARefusedRunAgainSinglyTest`; counted as "refused" on the diagnostics page's
  UDP GSO row). Write runs with a real promise, never `voidPromise()`: lost silently, they stalled
  downloads for as long as the kernel remembered the path. Under epoll the NAT-T socket also receives with
  `recvmmsg`, 16 slots of `max-datagram-size` each: recvmmsg truncates what doesn't fit a slot.
  `EmbeddedChannel` runs pending tasks on every write, so test batching on a real loop
  (`BatchedFlushTest`, `DatagramBatcherTest`). macOS is always NIO: run the suite in a Linux
  container to exercise epoll (`docker run ... maven:3.9-eclipse-temurin-25 mvn -o package`); always
  `clean` there when the sources were copied in with their times kept (`rsync -a`, `cp -p`): an
  older source than its class in `target/` isn't recompiled, and the run tests stale code.
- `engine/` is the VPN itself, free of Curacao, Jetty and config (beyond `util/Logs` and the
  `EspressoException` base class); `components/` and `controllers/` wire it into the app.
- `engine/ike/` is the IKE wire format, free of I/O: `IkeHeader`, `Payload` (generic chain),
  `IkeMessage` (plain and SK-encrypted encode/decode), `payload/*` (typed payloads), `UdpEncapsulation`.
- `engine/ike/sa/` is the protocol: `IkeResponder` (dispatching to one class per exchange:
  `IkeSaInitExchange`, `IkeAuthExchange`, `CreateChildSaExchange`, `InformationalExchange`, over
  `ExchangeContext` and `EncryptedRequests`; IKE_SA_INIT, IKE_AUTH with PSK, CREATE_CHILD_SA rekeys of
  Child and IKE SAs, INFORMATIONAL incl. Delete and MOBIKE), `ProposalSelector`, `IkeKeys` (SKEYSEED /
  prf+), `IkeSa` (with `PeerAddress`, where its client is, and `LastResponse`, its last answer), `ChildSa` (also the ESP packet format), `ReplayWindow`, `SaRegistry`.
- `engine/crypto/` wraps JCA: `PacketCipher` (AES-GCM / AES-CBC+HMAC for both SK and ESP), `KeyExchange`
  (MODP-2048 group 14, ECP 19/20/21, Curve25519; `ProposalSelector` negotiates only 14, 19 and 31), `PrfAlgorithm` (on kolich-security's `HmacSigner`).
- `engine/net/` is the userspace network stack: `NetStack` dispatches client IPv4 packets (`PacketDispatcher`, with
  `FlowManager` for the flow tables and `Destinations` for destination policy); `TcpFlow` terminates
  each TCP connection (the state machine toward the device) and relays it over a Netty socket,
  `TcpUpstream` (the connect, pulled reads, the close; its events come back as `TcpFlow.onUpstream*`;
  backpressure via `AUTO_READ` off + write water marks). `TcpReceiver` takes the device's data to
  it and `TcpSender` sends the server's to the device, its place in the sequence space in
  `SendSequence` (una, nxt, highest sent, the FIN, `rewind()`), pacing its window toward the client
  (`Pacer`, Linux's 2x/1.2x cwnd/srtt in 2 ms bursts, which also holds the wake-up timer) and
  restarting it after idle (RFC 5681 4.1), so bursty flows don't flood Wi-Fi. Keep each of these
  well under the 500-line limit: new TCP behaviour goes in the class it belongs to, or a new one. ACKs are
  bounded by the highest sequence ever sent (`SendSequence.highestSent()`), never `nxt()`, which a timeout rewinds:
  the client may then acknowledge, at once, everything it held past the hole
  (`LossyDownloadEndToEndTest`). A zero window is probed a byte at a time on the retransmission
  timer, without shrinking cwnd (a slow client isn't loss); when the window reopens with a probe out,
  `TcpSender.onAck` rewinds to `sndUna_` and drops the backoff: a client with a full buffer drops the
  probe, and sending on past it left a hole that waited seconds for a backed-off timeout
  (`ZeroWindowEndToEndTest`). Completing the handshake calls `trySend`: under epoll a server's data
  and FIN can be read in SYN_RECEIVED, and nothing else would send them (`EarlyServerCloseEndToEndTest`,
  epoll-only). `seqGt` lives in `TcpSegment`. Fast recovery is NewReno (RFC 6582); `UdpFlow` relays UDP; the pool's gateway address answers ping and forwards DNS. Each flow
  keeps its own counters for the device page's live connections (`NetStack.connections`): `TcpFlow`
  reads the TLS server name from its first bytes (`Sni`, buffering up to 8 KB: post-quantum ClientHellos
  span two segments), and DNS responses relayed from port 53 feed `Hostnames` (per client, LRU, from
  `Dns`). Both parsers read untrusted bytes: lengths checked, DNS pointers only backwards.
- `engine/metrics/` is in-memory activity, kept across restarts only with `espresso.state.dir` (`/run/espresso`
  in production): `VpnServer` saves `Activity.save()` there every `espresso.state.save-interval` and once more in
  `destroy()`, as JSON (`engine/state/StateFile`, `espresso.state.json`), and `Activity.restore` puts it back
  in the constructor, each 24-hour history moved on by the wall-clock minutes since (`TrafficHistory.restoreInto`;
  the monotonic clock starts again with the process). `Activity` (an `IkeResponder.Listener`,
  loop confined) keeps per configured client totals, a `TrafficHistory` (1,440 one-minute buckets), a
  `LatencyHistory` per direction (each minute's lowest TCP round trip to the device, from `TcpFlow`'s
  handshake and RTO samples, and to the internet, from its upstream connect time, skipped for the
  gateway and local networks), `CounterHistory`s (TCP data segments sent and retransmitted, connections
  opened, bytes by `Protocol`: TCP, UDP, QUIC = UDP port 443) and a `GaugeHistory` (connections open),
  and the last 100 events, and the last 50 kinds of packet `NetStack` refused for it (`Activity.Refused`:
  protocol, destination, reason, count; a repeat moves to the front), which the device page lists
  under its live connections: the only view of what a device sends that Espresso drops. Flows get their client's `NetStack.Meter` once, when they open (an
  `Activity` client is one), so per-segment counting needs no lookup and a flow that closes after its
  SA is gone is still counted; unknown identities share one bounded log. `VpnServer` feeds it per packet with
  one map lookup. `controllers/Metrics` serves `/metrics` with `PrometheusText` (text format 0.0.4) via
  curacao-freemarker's `Utf8TextEntity`.
- `components/config/ConfigSummary` lists the notable settings for the configuration page and `/api/v1/config`,
  each with its source from the value's `ConfigOrigin` ("default" for `application.conf`, else the file
  name or "system properties"). Never keys.
- `controllers/api/v1`: `Status` (`/status`, `/sas`, `/events`, `/config`) and `Clients` (`/psk`, `/clients`,
  `/clients/{id}/mobileconfig`, generated by `components/profile/MobileConfig` and served as
  `entities/api/response/MobileConfigEntity`, which sets its own Content-Disposition from `getHeaders()` so the
  file saves as `<id>.mobileconfig`, and `/clients/{id}/activity`),
  and `Dashboard` (`/overview`, `/throughput`, `/devices`, `/devices/{id}`, `/devices/{id}/connections`, `/activity`,
  `/diagnostics`: each status page's view record as JSON; the config page reads `/config`).
- An API route returns its record as is: the records under `entities/api/response/v1` and the page
  records in `components/views/` implement the marker `entities/api/response/ApiResponse`, which
  `mappers/response/api/EspressoApiResponseMapper` renders as a 200 of UTF-8 JSON. `engine/` records
  (`ThroughputMeter.Live`, `ClientSnapshot`) stay free of it: a v1 record wraps each with
  `@JsonValue`, so the JSON is the engine record's own. A failure is thrown, never returned: an
  `exceptions/api/EspressoApiException` (`ApiNotFoundException` for an unknown client), which
  `EspressoApiExceptionResponseMapper` renders as `{"error":"<message>"}` with its status. Both mappers
  extend curacao-jackson's, given `EspressoJacksonObjectMapper`'s mapper: the record mapper is only a
  constructor on `AbstractJacksonReturnTypeMapper`, and the exception mapper is an `AbstractJacksonExceptionMapper`,
  which sends the exception's own status and headers with the body `toError` returns; if
  `toError` throws or returns null, Curacao logs an ERROR and sends the status and headers without a body.
  No route returns a `ResponseEntity`, so there is no mapper for one. A route never returns null: Curacao
  neither renders nor completes a null result, so the request hangs until the async timeout.
- `components/views/` is the status pages' one model: one record per file (`Overview`, `Device`,
  `DeviceDetail`, ...; `package-info.java` describes them), which `Views` (a component) builds from
  `VpnServer`, with `ConnectionsPage` (a device's open connections and refused packets), `Charts` (SVG
  path data per `Chart` size; `LatencyLines` draws the latency over it) and `Formats` (bytes, rates, milliseconds, durations). The records only
  hold values: the mapping from `VpnServer`'s types is in `Views` and `ConnectionsPage`. `Dashboard`
  serves them as JSON and the front end draws them; add a page's data to its record. Records carry preformatted strings and charts as SVG path data, so the
  front end does no date, number or chart math. The one exception is the overview's live chart
  (`LiveThroughput.vue`): `/throughput` is each of the last 62 seconds in bits per second
  (`ThroughputMeter.live`), polled every second. The chart redraws every animation frame for a
  clock, not when a poll lands (polls drift, which jittered): it places the server's numbered
  seconds on the browser's clock and scrolls 2 s behind, at its real pixel size, snapped to device
  pixels so the step lines stay sharp (no CSS transforms, which blur while they animate). Rates are
  formatted in `vue/format.js`. Path ids arrive percent-encoded: `util/PathSegments.decode`.
- **Front end**: `controllers/Index` renders `templates/index.ftl` (FreeMarker, through
  `EspressoFreeMarkerContent`) for every GET outside `/api/`, `/metrics` and `/static/`; the Vue app
  (`src/main/webapp`: `package.json`, `vite.config.js` and the sources in `vue/`, next to `static/` and `templates/`;
  Vite 8 + Vue 3 + vue-router, no other dependencies) mounts on `#app` and reads
  the context path and build from its data attributes. Routes (`vue/main.js`): `/` (overview),
  `/devices`, `/devices/:id`, `/activity`, `/config`, `/diagnostics`, and a not-found catch-all; each
  view loads its `/api/v1` record through `poll.js` (every 10 s, the device's open connections every
  2 s, paused while the tab is hidden, stopped by a 404; the config page loads once). A device's page
  has tabs (Traffic with every chart, Activity, Connections, Refused, Details), kept in the URL's query
  (`?tab=refused`): `App.vue` keys views by path, not query, so switching tabs doesn't remount the page.
  `ConnectionsTable.vue` works out each connection's rate from two loads in a row and sorts by the tapped
  heading. Links that leave the app (profiles, API, metrics) are plain `<a>`s built in `api.js`, from
  the context path, so they work through the VPN gateway too. `components/vite/ViteManifest` implements
  Vite's backend integration: it reads `static/app/manifest.json` for the hashed bundles, or, with
  `espresso.vite.dev-server` set, points the page at the Vite dev server. `vite.config.js`'s `base` and
  `outDir` must match `ViteManifest`'s `APP_DIR`. The frontend-maven-plugin installs Node into
  `src/main/webapp/node` (the system Node is never used) and runs `npm ci --ignore-scripts` and
  `npm run build`; its `npm ci` needs `package-lock.json` committed. Only `static/` and `templates/` go
  into the jar (`copy-resources` in the POM), never the sources, `node` or `node_modules`.

## Gotchas

- Everything parsed off the wire is attacker controlled. Parsers check every length before reading,
  throw `IkeParseException` or `CryptoException`, and callers count and drop; anything else that escapes
  `IkeResponder.onMessage` is logged as a bug and dropped.
- Handlers parse *every* payload before changing any state (`IkeAuthExchange.AuthRequest`): a parse error
  half way through IKE_AUTH used to leave an SA established and a virtual IP leaked. IKE_SA_INIT too,
  before rationing or DH: a malformed Notify used to spend a key exchange first. INFORMATIONAL too: a
  malformed Delete after a good one used to remove the good one's Child SAs and then be dropped
  (`HardeningEndToEndTest.malformedDeleteAfterAGoodOneDeletesNothing`). `PayloadFuzzTest` runs
  every parser over random bodies; only `IkeParseException` may escape (else it's logged as a bug, at
  most once a minute).
- DoS defences, each with a test in `HardeningEndToEndTest`, `CookieEndToEndTest`,
  `HalfOpenPerAddressEndToEndTest`, `HalfOpenEvictionEndToEndTest`, `TunnelEndToEndTest`,
  `BufferBudgetEndToEndTest` or `DeviceLimitsEndToEndTest`: COOKIE challenges past
  `ike.cookie-threshold` half-open SAs (before any DH); past `ike.half-open-limit`, a new client (one
  that passed every check, key exchange limits included) evicts a half-open SA instead of being
  refused, so a few hosts answering COOKIEs can't hold every slot: `SaRegistry.evictableHalfOpen`
  picks the longest waiting of the network holding the most, and never one younger than
  `SaRegistry.MIN_EVICTION_AGE_MILLIS` (2 s), so a real client between IKE_SA_INIT and
  IKE_AUTH keeps its slot; when every slot is that young the newcomer is refused before any DH
  (evictions and refusals are counted on the diagnostics page). Source limits count per network
  (`SourcePrefix`: /24 for IPv4, /64 for IPv6), not per address: `ike.half-open-per-address`
  half-open SAs per network, counted separately for requests that did and didn't answer a COOKIE (so
  spoofing a victim's address can't lock it out; likewise only COOKIE-verified requests count toward
  `key-exchange-rate-per-address`); `KeyExchangeLimiter` also caps all key exchanges at twice
  `key-exchange-rate` a second, COOKIE or not, since many networks each within its allowance had no
  limit together (and each DH runs on the event loop), each refused there counted apart
  (`keyExchangeCeilingRefused`, `KeyExchangeCeilingEndToEndTest`). Past the ceiling a reserve of half
  the rate a second is left for COOKIE-verified requests from a network granted no COOKIE-verified
  key exchange in the last 10 s (`KeyExchangeLimiter.QUIET_MILLIS`): a storm from 8 or more networks
  answering COOKIEs held the ceiling every second and kept every new device out; now each of its
  networks takes one from the reserve per 10 s, so it needs ten times the reserve in networks.
  That recency is per site (`SourcePrefix.siteOf`: /24, or /48 for IPv6, where one host may hold
  hundreds of /64s); every other per-network limit stays /64, so a carrier's neighbours don't share
  them. Grants without a COOKIE never make a network recent (spoofable). Before the reserve, a pool
  of a quarter of the rate a second for addresses a device has logged in from (`KnownSources`,
  remembered at IKE_AUTH: the exact IPv4 address, not its /24, or the IPv6 /64; the 64 latest,
  memory only; 5 each per 10 s; `KnownSourceEndToEndTest`: only a login that authenticated adds one):
  through the reserve alone a family behind one address got a device in every ~11 s during a storm.
  A known source is an address, not a device: whoever shares it (carrier NAT, a hotel's Wi-Fi)
  shares its five, but a storm can neither add sources nor push them out. Integer division: below
  a rate of 4 there is no pool, below 2 no reserve. `tryAcquire` returns an
  `Outcome`; only loopback in tests, so the reserve is tested in `KeyExchangeLimiterTest` alone.
  `ike.half-open-limit` must be more
  than `KeyExchangeLimiter.mostWithin(key-exchange-rate, MIN_EVICTION_AGE_MILLIS)` (8.25x the rate, the
  ceiling, the reserve and the pool: windows start at a request and last a second, so 2 s touch at most 3), checked at load
  (`EspressoIkeConfig.checkHalfOpenLimit`); smaller, a flood at the ceiling kept every slot younger
  than 2 s and refused every new client. Default 256; `HalfOpenEvictionEndToEndTest` uses rate 1,
  7 slots and holders 600 ms apart. `ProposalSelector` agrees only to DH groups
  19, 31 and 14 (not ECP-384/521, several times costlier); at most 4 IKE SAs per client, enforced at IKE_AUTH
  *and* at IKE rekey (rekeyed SAs linger); 4 Child SAs per IKE SA; 10 CREATE_CHILD_SA requests per
  device at once, then one a minute (`RekeyLimiter`, before any Diffie-Hellman; `TEMPORARY_FAILURE`
  past it, counted on the diagnostics page; `RekeyLimitEndToEndTest`), since a rekey and a Delete of
  the old SA stay under the SA limits; reserved/zero SPIs refused; retired Child SAs not rekeyable;
  client TCP MSS floored at 536; `network.max-buffered-bytes` capping TCP data
  held across all flows, and `max-buffered-bytes-per-device` each device's share (`engine/net/BufferBudget`).
  A flow's send buffer (`SendBuffer`) is charged its capacity, not its unacknowledged bytes. It used to be
  charged only for unacknowledged bytes, so a drained buffer's array went uncounted. It's a ring: never
  compact it (moving a full megabyte per read made a buffer held full by a slow client ~190x slower;
  `SendBufferTest.heldFullMovesNothing`). It grows to 64 KiB,
  then only by doubling, and only when the budget affords the whole step (never a full copy for a few
  KB); ACKs shrink it once a quarter full but not below 64 KiB, and the 15 s reaper trims it below that
  and frees it once empty. Once a server's FIN arrives (RDHUP), Netty's epoll reads the socket to the
  end in one read loop, in one task, whatever the allowance (`EpollRecvByteAllocatorHandle.continueReading`
  skips ours), with nothing else run on the loop until it is done. So `BudgetedRecvAllocator` reads the
  usual size once a loop goes on with nothing allowed (a pull with nothing allowed still reads a byte),
  and `SendBuffer.write` grows the ring by exactly a byte past the allowance (a pull that lost a race),
  but puts anything further in an overflow of chunks after the ring, charged (bytes plus
  `SendBuffer.CHUNK_OVERHEAD` each) to `BufferBudget`'s drain allowance, half the budget in all and per
  device, never to the budget itself. Grown a byte at a time, each copying the whole buffer, the ring
  stalled the loop for minutes under fast.com; doubled, it overshot the device's share by up to a
  megabyte per flow, so a device whose servers all closed at once stalled every other device. A write
  past the drain allowance returns false and `TcpFlow` aborts the flow (`SendBufferTest.bytesPastTheAllowanceCopyLittle`,
  `drainPastItsAllowanceIsRefused`, `readsAndAcknowledgesAcrossTheOverflow`,
  `BudgetedRecvAllocatorTest.readLoopGoingOnWithNothingAllowedReadsTheUsualSize`,
  `ServerCloseEndToEndTest`, which only fails under epoll: run it in the Linux container too). So the
  heap holds at most 1.5x `max-buffered-bytes` of TCP data; `tools/espresso.service` runs with
  `-XX:+ExitOnOutOfMemoryError` so a heap that runs out anyway restarts the service rather than
  limping on, and `-XX:G1HeapRegionSize=4m`: with the default 1 MiB regions on a 256 MiB heap, a
  ring of 512 KiB or more is a humongous allocation, taking whole regions (a 1 MiB + 1 byte ring
  takes two), which roughly doubled what the budget's bytes cost in heap.
  A device is its identity: its limits, `max-flows-per-client` too, cover all of its IKE SAs' virtual IPs.
  Of those 256, an eighth is kept for its TCP and an eighth for its DNS (`BufferBudget.keptForOthers`), so
  UDP flows can't take them all. Only port 53 of the gateway counts as DNS, and any other server's as UDP
  (`UdpFlowTest.otherServersPort53LeavesRoomForLookupsTest`): an app can open those as it likes. TCP flows are shared between devices
  by `network.max-tcp-flows-share` (0.75): one opens another only while it has fewer than share / (1 -
  share) times what is still free (`hasTcpShare`; 3 times), so a device alone stops at three quarters (64
  of 85, 192 of 256) and it takes four or five, each opening all it can, to leave none for the next; at
  1.0 nothing is shared. Open flows
  are never closed to make room (`BufferBudgetTest.busyDevicesLeaveTcpFlowsForOthersTest`). A UDP flow's server
  keeps it open for at most 5 idle timeouts after the device's last datagram (`UdpFlow.isIdle`,
  `UdpFlowTest`): a server that never stopped sending held it for good.
  `network.max-tcp-flows` caps every device's TCP flows together (`BufferBudget.openFlow`; UDP flows
  don't count: each DNS lookup is one, held 15 s), and each upstream TCP socket asks for a fixed 1 MiB
  `SO_RCVBUF` and `SO_SNDBUF` (`FlowManager.UPSTREAM_TCP_SOCKET_BUFFER`):
  left to Linux's autotuning, kernel socket memory, which the budget doesn't see, grew to
  `tcp_rmem`'s maximum per socket, shared with every other service on the host. 1 MiB, not 256 KiB:
  a fixed buffer turns autotuning off, and 256 KiB held one flow to about 40 Mbit/s at 50 ms RTT
  (1 MiB: about 160). Linux needs `net.core.rmem_max`/`wmem_max` at least that, or the socket
  gets less than autotuning would have given it. Linux counts double the request, so a flow whose
  client stopped reading holds about 2 MiB of `tcp_mem`, which every service on the host shares:
  the send buffer likewise for an upload whose server stopped reading. A 256 KiB send buffer was
  tried and capped uploads at about 40 Mbit/s (fast.com, 2026-12-23), so both are 1 MiB and
  `max-tcp-flows = 85` keeps every flow stalled both ways at once near 340 MiB, under `tcp_mem`'s
  hard limit (about 353 MiB on a 4 GB host; 100 such flows were about 400). A device's RST resets the upstream connection too (`close(true)`): closed with a FIN, a
  socket with unsent upload data lingered as a kernel orphan for about a minute, outside
  `max-tcp-flows` (`ClientResetEndToEndTest`). A flow both sides finished closes its socket 10 s later,
  or once every write of the device's data is done, with a FIN (a reset would lose what a slowly
  reading server hasn't read), after setting a 30 s `TCP_USER_TIMEOUT` (`TcpUpstream.expireIfStalled`,
  epoll only); if the server takes nothing for 30 s while writes are still queued, with a reset. A
  server still taking data counts as activity for the reaper (`TcpFlow.getLastActivity`). Known limit:
  that is when Netty hands data to the kernel, not when the server reads it, so the last ~2 MB in
  the kernel's send buffer looks idle, and a server reading under roughly 25-30 KB/s can be reset
  (the 30 s stall, or the reaper's 60 s for half-closed flows) before it has the whole upload; it
  sees the reset, never a clean end. A server
  that sent its FIN and never read the rest left the socket an orphan, holding the upload, for about a minute
  (`FinishedUploadEndToEndTest`, whose orphan half runs only under epoll, on Linux 5.11 or later, and takes ~30 s). Defaults: 256 flows per device, 85 TCP flows in all.
  Upstream reads are sized to what the flow may still buffer (`BudgetedRecvAllocator`; with `autoRead`
  off Netty reads one buffer per pull, which used to be up to 64 KiB past the budget), and each upstream
  write is charged `TcpFlow.WRITE_OVERHEAD` on top of its bytes.
- Only the *newest* authentic ESP packet (highest sequence number, `ChildSa.Opened.newest`) moves the
  client's address; a late one inside the replay window must not move the tunnel back. Nor, for 5 s
  after a MOBIKE move, may the newest one if it comes from the address the client left
  (`IkeSa.followEsp`): a phone switching networks still sends there, and following it sent replies to
  the old network until the phone spoke again. New ports at its current address (a NAT's) are always
  followed, and past the 5 s so is the old network. Authenticated IKE requests always move it. A move
  to another address by ESP alone is logged at DEBUG (`ClientTrace`), at most every 10 s per SA.
- "Removing stale ... after INITIAL_CONTACT; last heard from Ns ago": the client started over without
  closing its old SA. N counts from its last authentic packet, so a long one is a client cut off *or*
  merely idle (NAT keepalives aren't authenticated and don't count, nor do repeated requests). The DEBUG
  line after it is `ClientTrace`, whose own logger in `logback.xml` turns it on (DEBUG, as shipped) or
  off (INFO): "repeated 4x until 2s ago" is a client that wasn't getting our answers (after IKE_AUTH, it
  never knew it was connected); "not repeated", one that started over by itself or whose requests no
  longer got here.
- TCP sequence arithmetic is modulo 2^32: compare with `seqGt`, and widen offsets to `long` before
  negating (`-Integer.MIN_VALUE` overflows).
- `network.dns-client-subnet`: DNS a device sends the gateway (UDP only, never to a resolver of its own)
  gets an EDNS Client Subnet option with its VPN address (`engine/net/ClientSubnet`, in `UdpFlow`), so
  a resolver that reads the option can tell VPN devices apart. A query without an OPT record gets one
  offering 512 bytes, and the OPT record in its answer is taken out again (RFC 6891 7: none to a device
  that sent none). Unusual queries (TSIG, opcodes, more records) are left alone. `ClientSubnetTest`,
  `ClientSubnetEndToEndTest`.
- Split tunnels are server side: `network.routes` narrows TSr (`IkeAuthExchange.narrowResponder`), which
  iOS installs as routes, plus the pool so the gateway's DNS stays reachable. `ChildSa.allowsDestination`
  drops client packets outside TSr (`espOutsideSelectors`). The profile's `IPv4.OverridePrimary` only
  applies to Cisco IPsec and L2TP, not IKEv2.
- `profile.on-demand` (one rule, `Action = Connect`) and `profile.dead-peer-detection` go into the
  profile's IKEv2 dictionary; a rate slower than `ike.idle-timeout` logs a warning at startup.
  `profile.kill-switch` adds IncludeAllNetworks (plus ExcludeLocalNetworks from `kill-switch-allow-lan`)
  and is refused at startup with split `network.routes`, which would leave devices with no internet.
  `profile.cellular-fallback` adds EnableFallback (iOS only, so left out when off): a second IKE SA over
  cellular, with a virtual IP of its own, within the 4 per device. Unverified: whether iOS sends
  INITIAL_CONTACT on it, which would close the Wi-Fi one (look for "Removing stale ...; last heard from
  0s ago").
- The device page's roaming chart is `engine/metrics/RoamingHistory`: MOBIKE moves to another address (a
  new port alone isn't one) and SAs closed as REPLACED, in series by how long each had been silent
  (under 10 s, under a minute, longer). A device that closed its tunnel itself and logged in again isn't
  counted. The REPLACED event in its log says the silence too.
- SAs Espresso doesn't know (e.g. clients connected from before a restart) get unprotected hints:
  INVALID_IKE_SPI in response to an encrypted request (RFC 7296 2.21.4), and an INVALID_SPI
  INFORMATIONAL for unknown-SPI ESP (1.5) only from an address with no IKE SA and only for packets at
  least as large as the hint. `NotifyLimiter` caps them at 1/s per peer and 20/s in all. Clients may
  ignore them (strongSwan does); iOS's behaviour is unverified.
- The admin API over the tunnel (`network.admin.enabled`): `NetStack` maps only gateway:80 to
  `AdminAddress`, which `Application` publishes once Jetty has started (it may listen on port 0).
  That mapping and the forwards (`network.forwards`: `NetStack.Forward`, TCP only, gateway port →
  configured loopback or private `address:port`, optionally per device by identity from the IKE SA)
  are the only ways through the tunnel to loopback. A forward's target never comes from the client;
  `EspressoNetworkConfig.parseForwards` refuses public, link-local and pool destinations and ports
  53 and 80 (`ForwardingEndToEndTest`, the Forwarding page from `/api/v1/forwarding`). A forward's
  `https` only changes the page's link to `https://`: Espresso never terminates TLS.
- Post-quantum PPKs (RFC 8784): per-client `ppk`/`ppk-required`. USE_PPK is echoed only if any client
  has one; `IkeAuthExchange.decidePpk` follows RFC 8784 Table 1 (a known PPK ID with the wrong key fails,
  NO_PPK_AUTH is only for a PPK the server lacks). `IkeKeys.withPpk` mixes SK_d/SK_pi/SK_pr; SK_e/SK_a
  stay; Child SAs and IKE rekeys inherit the mixed SK_d. Beware the RFC's naming: SK_d' is the unmixed
  key. Interop-tested against strongSwan (`ppk_id`, `ppk_required`).
- Disabling a device (`PUT`/`DELETE /api/v1/clients/{id}/disabled`, the switch on its page):
  `VpnServer.setEnabled` changes `disabled_` and calls `IkeResponder.disconnect` in one event-loop
  task, so no IKE message lands in between. IKE_AUTH checks it only after AUTH verifies, so a wrong
  key stays a failed login and only the device learns it's disabled. The user's rules: a disabled
  device's activity log gets one DISABLED event ("disconnected" if it was connected; its
  `Closed.DISABLED` close logs nothing), and its own (right-key) tries to connect are never logged
  until ENABLED; but failed logins with its identity (a wrong key: usually someone else, though a
  stale PSK or PPK on the device looks the same) are logged and counted as ever. The per-try
  journal line is DEBUG, since on-demand retries all along. Memory only, by design: a restart
  enables everything again. The routes are PUT/DELETE (a CORS preflight Espresso never answers)
  and, like every API route, pass `AllowedHostFilter` (below); `DisableEndToEndTest`.
  `Views.toEvent` is an exhaustive switch with no default: give every new `Activity.Kind` its words.
- DNS rebinding: a page can point a name of its own at Espresso's address and then use the API as
  its own site, but its requests still carry that name. Every controller extends
  `controllers/AbstractController`, whose `@Controller(filters = {AllowedHostFilter.class,
  ApiAuthenticationFilter.class})` Curacao runs on each of its subclasses' routes, before a route's own
  filters. `AllowedHostFilter` refuses a `Host` (port stripped, lower
  cased) not in `espresso.api.allowed-hosts` with a 403, as JSON through
  `mappers/response/api/EspressoApiExceptionResponseMapper`: `{"error":"Invalid Host"}`, which on
  purpose says nothing of what's allowed or where that's set. A new controller extends
  `AbstractController`; a subclass can't drop its filters. The JDK HttpClient can't set `Host`, so `AllowedHostFilterTest` mocks
  it; `AdminOverTunnelEndToEndTest` sends raw HTTP through the tunnel. Index is filtered too: it holds
  no data, but a host missing from the list then gets a 403, not a page whose every API call fails. A
  device that gets "Invalid Host" opened Espresso at a name missing from `espresso.api.allowed-hosts`.
- HTTP Basic: `AbstractController` lists `ApiAuthenticationFilter` after `AllowedHostFilter`, so a
  foreign Host gets its 403 before any prompt. The filter runs
  before Curacao maps a route's arguments, so nothing of a request is read for someone not logged in;
  anyone else gets a JSON 401, an `ApiUnauthorizedException` that carries
  `WWW-Authenticate: Basic realm="Espresso", charset="UTF-8"` (what makes a browser prompt) for the
  exception mapper to send, so the filter writes nothing to the response, and the user let in is left
  under `ApiAuthenticationFilter.USER_PROPERTY`.
  `components/api/ApiAuthenticator` checks `espresso.api.users` (bcrypt hashes from
  `tools/HashPassword.java`, via kolich-security's `PasswordHasher`; jbcrypt is declared because it's
  optional there) and remembers a login that matched as a keyed digest, since bcrypt is slow on
  purpose and the pages poll every few seconds; an unknown name is checked against a user's hash all
  the same, so timing doesn't tell names apart. No users means every request gets a 401.
  `controllers/RoutesTest` checks that every controller extends `AbstractController` (update its count
  with a new controller); `LoginEndToEndTest` that the filters run on one route of each; test helpers log in through `AbstractEndToEndTest.loggedIn`.
- Log peer-supplied strings (identities) through `util/Logs.safe`, never raw.
- Performance: the ESP path is one allocation per packet (`ChildSa.seal`/`open` use a scratch buffer
  and `PacketCipher.sealInto`/`openInto`; `TcpSegment.build` writes the whole IPv4 packet in one array).
  `TcpFlow` does RFC 7323 window scaling (shift 7) when the client offers it, without which a flow is
  capped at 64 KiB per round trip, and its retransmission timer is lazy (an ACK moves a deadline instead
  of rescheduling a task). ChaCha20-Poly1305 (RFC 7634, transform 28, no Key Length attribute) is
  supported for IKE and ESP; `profile.encryption` picks what profiles ask for.
  `tools/CryptoBench.java` measures each cipher on a given JVM.
- AES-GCM ciphertext need not be block aligned: strongSwan sends unpadded SK payloads. Only CBC checks
  alignment (`PacketCipher.open`); `CryptoTest.gcmOpensUnpaddedCiphertext` guards this.
- NAT detection always claims the responder is behind a NAT, so every client uses UDP 4500 and
  UDP-encapsulated ESP — the only ESP Espresso can receive without kernel help.
- `NetStack` refuses loopback, link-local (cloud metadata), the client pool, multicast and reserved
  destinations; tests reach a local echo server through the gateway's DNS forwarding instead
  (`-Despresso.network.dns`).
- curacao-jetty12-server requires a base resource: `src/main/webapp` from the source tree, or `webapp/`
  on the classpath in the fat JAR. Don't delete `src/main/webapp`.
- Curacao reads its configuration once per JVM: a fresh JVM per test class (surefire `reuseForks=false`).
- Netty 4.2: use `ChannelOption.RECVBUF_ALLOCATOR` (the old name is deprecated, and warnings are errors);
  UDP channels need a `FixedRecvByteBufAllocator` sized for the largest datagram.
- A hand-configured iPhone (no profile) proposes AES-CBC-256/HMAC-SHA2-256/MODP-2048 and rekeys with
  MODP-2048 PFS; `TunnelEndToEndTest.acceptsIosManualConfigurationDefaults` covers it. Don't drop
  group 14 or CBC+HMAC.
- Static files (`src/main/webapp/static`, including Vite's `static/app`) are served by Jetty's
  `ResourceServlet` at `/static/*` (`Application`: no directory listings,
  `pathInfoOnly=false`, cached an hour; Vite's file names carry a content hash, so a new build is fetched
  at once). Never inline `<script>` in `index.ftl`: `HtmlCompressor` runs it through an ES3-era
  compressor that rejects modern syntax.
- FreeMarker: HTML output with auto-escaping; compatibility 2.3.35 so records work as properties,
  which needs `Multi-Release: true` in the fat JAR (set). The minifier strips line breaks, so keep each
  sentence on one template line.
- Never log key material.

## Code Style

Checkstyle and PMD (rules from kolich-build-config via kolich-parent) run in
`mvn package`, and compiler warnings are errors. Notably: `final` params/locals, member fields end in `_`,
non-exception classes are `final`, method/record parameters start on a new line, wrapped lines indent
exactly 8 more than the statement, fields before nested types, `/* package */` on package-private
members, Javadoc summary sentences end with a period, and the MIT license header is on every `.java` file.
Records: built with `new X(...)`; an `of(...)` only where it does work the constructor doesn't
(defaults, fewer arguments: `Payload.of`, `NotifyPayload.of`), and no `from<Source>(...)`: a record
never knows the type it is built from, the caller maps. Each record's compact constructor checks every
reference component that isn't `@Nullable` (`checkNotNull(x, "X cannot be null.")`), the state file's
records too (Jackson builds them through it): there, a field `StateFile`/`Activity` already read as
possibly missing (`orEmpty`, a null check) is `@Nullable`, the rest are required, and a file missing one
fails to read and starts afresh, as before. Mark a component `@Nullable` when it can be null (its
Javadoc says so) or the constructor throws at runtime.
Builders: every setter and the `build()` go on a line of their own, however short the chain; only what makes
the builder stays on the first line (`new Foobar.Builder(type)`, then `.setBody(body)`, then `.build()`). A
builder held in a local is finished with a plain `names.build()`.

Collections: Guava `Immutable*` wherever possible, `Lists.newArrayList()` / `Maps.newHashMap()` /
`Sets.newHashSet()` otherwise. The style these rules enforce, and the parts no rule can
check, are written down in `CODESTYLE.md` at the root of kolich-parent: read it before writing new code.
Since kolich-parent 1.4.0 the rules also require: fields assigned in a constructor rather than where they
are declared, public methods before private ones, a method that can return null annotated `@Nullable`,
Javadoc in prose without `@param` or `@return` tags, streams collected with Guava's immutable collectors
(never `Collectors.toList()` or `Stream.toList()`), test method names that end in `Test`, and files of at
most 500 lines.
