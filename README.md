# ☕️ Espresso VPN

Espresso is a self-hosted IKEv2 VPN server, written in Java, that works with the VPN client built into
iOS and macOS (Settings → VPN). No app needed.

<p>
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/overview-dark.png">
    <img src="docs/overview-light.png" alt="Espresso's overview page: live throughput, the last 24 hours, and each device" width="100%">
  </picture>
</p>

<p>
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/devices-dark.png">
    <img src="docs/devices-light.png" alt="The devices page: each device's connection, traffic and latency" width="100%">
  </picture>
</p>

## Features

- **No app to install.** Works with the IKEv2 client built into iOS and macOS. Espresso makes each
  device's configuration profile: AirDrop it to the device, install it, connect.
- **Stays on as you move (MOBIKE, RFC 4555).** Walk out of the house from Wi-Fi onto cellular, or back,
  and the tunnel follows the device to its new address without reconnecting. Connect On Demand brings
  it back after it drops, and an optional kill switch keeps traffic from going around the tunnel
  meanwhile.
- **Modern encryption.** ChaCha20-Poly1305 or AES-256-GCM, with perfect forward secrecy on every rekey,
  and optional post-quantum preshared keys (RFC 8784) for iOS 18 and macOS 15.
- **All in userspace.** ESP and a small TCP/UDP network stack in Java: no kernel IPsec, TUN device,
  routing or firewall rules. One runnable JAR, needing only UDP 500 and 4500.
- **Full or split tunnel.** Everything through the VPN, or only the networks you list.
- **Per-device settings.** Each device has its own key, and can have its own Connect On Demand, kill
  switch and post-quantum key.
- **Status pages and metrics.** Live throughput, each device's last 24 hours of traffic and latency,
  connections and failed logins, configuration and diagnostics, also reachable from inside the tunnel;
  Prometheus metrics too.
- **Hardened for the internet.** Cookies and half-open limits, overall and per source network, against
  IKE_SA_INIT floods, and a client between IKE_SA_INIT and IKE_AUTH is never evicted; only
  authenticated packets can move a tunnel to a new address. Buffer memory and open connections are
  capped per device and in all, so no device can take the server's memory from the others.
- **Fast on Linux.** Netty's native epoll transport, batching datagrams with `recvmmsg`, `sendmmsg` and
  UDP GSO.

## How it works

Espresso speaks standard IPsec: IKEv2 negotiates keys, and every packet between the phone and the server
is encrypted and authenticated with ESP (ChaCha20-Poly1305 or AES-256-GCM). What's different is *where* that happens. Most
Linux VPN servers hand the negotiated keys to the kernel's built-in IPsec (XFRM), which encrypts packets.
Espresso does the ESP encryption itself, in Java. It also gets tunnel traffic onto your network itself,
through a small userspace network stack that turns each connection from the phone into an ordinary
socket from the server. That's what "userspace" means here: there's no kernel IPsec, TUN device, routing
or firewall setup. The only privilege it needs is binding UDP 500 and 4500, and it ships as a single
runnable JAR.

It has been tested end to end against strongSwan: connect, ping, DNS, HTTPS, Child and IKE SA rekeys
with PFS, and disconnect.

## Building

Requires JDK 25+ and Maven 3.6.3+.

    mvn clean package

This compiles, runs the tests, Checkstyle and PMD, builds the status pages' Vue front end
(`src/main/webapp`, with a Node that Maven downloads into `src/main/webapp/node`; your own Node is
never used), and produces `dist/espresso-vpn-0.1-runnable.jar`. The front end is built into the jar, so
running Espresso needs only Java.

To work on the front end with hot reloading, run the Vite dev server and point Espresso at it:

    cd src/main/webapp && PATH="$PWD/node:$PATH" npm run dev
    java -Despresso.vite.dev-server=http://localhost:5173 -Dconfig.file=... -jar dist/espresso-vpn-0.1-runnable.jar

## Running

    java -Dconfig.file=/path/to/espresso.conf -jar dist/espresso-vpn-0.1-runnable.jar

The HTTP admin API listens on http://localhost:8080/espresso (`--host` and `--port` change it):

| | |
|---|---|
| `GET /espresso/` | status pages (a Vue app drawn from the JSON below): an overview (each device and its last 24 hours, recent activity, warnings), then devices (each with its own page), activity, configuration and diagnostics |
| `GET /espresso/api/v1/config` | how the server is configured: each setting, and whether it's a default or set in the config file |
| `GET /espresso/api/v1/status` | listeners and counters |
| `GET /espresso/api/v1/sas` | connected clients: virtual IPs, algorithms, traffic |
| `GET /espresso/api/v1/psk` | a new random pre-shared key for a new client |
| `GET /espresso/api/v1/clients` | configured client ids (never keys) |
| `GET /espresso/api/v1/clients/{id}/mobileconfig` | the client's iOS/macOS profile |
| `GET /espresso/api/v1/clients/{id}/activity` | the client's traffic over the last 24 hours (per minute) and its connection log |
| `GET /espresso/api/v1/events` | every connection and failed authentication, newest first |
| `GET /espresso/api/v1/overview`, `/devices`, `/devices/{id}`, `/devices/{id}/connections`, `/activity`, `/diagnostics` | each status page as JSON: the same record the page draws, formatted for display, charts as SVG path data |
| `GET /espresso/metrics` | Prometheus metrics: server counters, per-client traffic, connections, latency to the device and to the internet, TCP retransmissions and connections, traffic by protocol, JVM basics |

Activity, traffic history and metrics are kept in memory, bounded per client (24 hours of traffic and
latency, the last 100 events). With `espresso.state.dir` set, they're also saved there every minute and
when Espresso stops, as `espresso.state.json` (`jq` reads it), and read back when it starts, moved on by
the time it was down: a restart or a deploy picks up where it left off. Under `tools/espresso.service`
that's `/run/espresso`, a RAM disk systemd keeps for Espresso across restarts and clears on reboot; in
development, `~/.local/state/espresso-vpn`.
Without it, everything starts again from zero when Espresso restarts, which Prometheus treats as a counter
reset. Failed logins with identities that aren't configured clients share one log, so strangers can't make
it grow.

The profile contains the client's key, which is why the admin API listens on localhost only by default.

### The status page from your phone

Devices on the VPN can open the status page at the VPN's gateway address, `http://<gateway>/espresso/`
(`http://10.77.0.1/espresso/` for the default pool), without any port opened on the server or the LAN.
The gateway address exists only inside the tunnel, and Espresso relays its port 80 to the admin API.

Every device on the VPN can then use all of the admin API, including every device's profile and key. To
turn this off: `espresso.network.admin.enabled = false`.

### Forwarding

The gateway can relay more of its TCP ports to services on the server's loopback or the local network,
so a device on the VPN reaches, say, a web page that listens on `127.0.0.1:8081` at
`http://<gateway>:8081/`, without opening a port anywhere:

```hocon
espresso.network.forwards = [
  { port = 8081, to = "127.0.0.1:8081", name = "Dashboard", path = "/" }
  { port = 8443, to = "192.168.0.1:443", path = "/", https = true, clients = ["iphone"] }
]
```

Each forward relays connections as they are, so HTTPS runs end to end (its certificate won't name the
gateway). A destination must be on loopback or a private network outside the pool, never the internet or
link-local, and can only come from the configuration. `clients` limits a forward to some devices; without
it every device on the VPN can use it, so forward only what they may all see. A connection to a port with
no forward, or one not for its device, is refused, and the device's page says why. The Forwarding page
lists the forwards and how much each is used, with a link to each that has a `path`: `http://` unless
`https = true`, for a destination that speaks TLS.

### Logging in

The pages and the API ask for a username and password (HTTP Basic): your browser asks once and sends
them with every request after, and curl takes them as `-u <username>`. List each user under
`espresso.api.users`, with a bcrypt hash of their password. Make it
with `tools/HashPassword.java` (other tools' `$2b$` and `$2y$` hashes are refused):

```
java -cp dist/espresso-vpn-0.1-runnable.jar tools/HashPassword.java
```

```
espresso.api.users = [{ username = "foobar", password = "$2a$12$..." }]
```

With no users, every page and API request is refused. The pages and the API also answer only the hosts
in `espresso.api.allowed-hosts` (localhost, 127.0.0.1 and ::1 to start with), so a web page can't
point a name of its own at Espresso (DNS rebinding): add the address you open the pages at, the VPN
gateway's for pages opened through the tunnel. Opened at any other, they answer 403, "Invalid Host".

### Configuration

Espresso is configured with HOCON using [lightbend/config](https://github.com/lightbend/config). Defaults,
with comments, are in `src/main/resources/application.conf`. A minimal config:

```hocon
include "application"

espresso {
  ike {
    bind = "0.0.0.0:500"
    nat-t-bind = "0.0.0.0:4500"
    server-id = "vpn.example.com"   # what phones connect to
  }

  network {
    pool = "10.77.0.0/24"           # phones get .2 and up; .1 is the gateway
    dns = "192.168.0.53:53"         # where DNS from phones is forwarded
  }

  clients = [
    { id = "iphone", psk = "<curl -u foobar http://localhost:8080/espresso/api/v1/psk>" }
  ]
}
```

### Choosing the encryption

Profiles ask for ChaCha20-Poly1305 by default. On a server without AES instructions, such as many ARM
boards, it is several times faster than AES-256-GCM; on a server with them, AES-256-GCM may win.
Measure on the server itself:

    java tools/CryptoBench.java

If AES-256-GCM wins, set `espresso.profile.encryption = "AES-256-GCM"` and reinstall each device's
profile. Espresso accepts both either way. For the full 4 MiB UDP socket buffers on Linux,
raise `net.core.rmem_max` and `net.core.wmem_max` to at least 4194304.

Espresso runs the whole tunnel on one thread by default. `espresso.network.threads = 2` moves encryption
onto a second thread, so a device can use two cores; more threads let several devices spread further.
Each device's tunnel stays on one encryption thread, so its packets stay in order.

On 64-bit Linux (x86-64, or ARM with a 64-bit JVM) Espresso uses Netty's
native epoll transport: it receives up to 16 ESP datagrams per system call (`recvmmsg`), sends a
burst in one (`sendmmsg`), and hands the kernel runs of full-size ESP to split itself (UDP GSO,
Linux 4.18+); elsewhere it uses NIO. The log says which (`Sockets use the epoll (recvmmsg, UDP GSO)
transport`), and the Diagnostics page also counts the GSO sends.
`espresso.network.transport = "nio"` forces NIO, to compare the two.

### Split tunnelling

By default everything from a device goes through the VPN. To send only some networks through it,
for example just your home network, list them:

```hocon
espresso.network.routes = ["192.168.0.0/24"]
```

Everything else then goes straight out of the device. Espresso hands these to the device as IKEv2
traffic selectors when it connects, so a change needs only a restart and a reconnect, not a new
profile. Packets a device sends anywhere else are dropped.

### Staying connected

`espresso.profile.on-demand = true` turns on Connect On Demand in new profiles: the device brings
the VPN up whenever it has a network, and brings it back after it drops, for example when Espresso
or the server restarts. Turning the VPN off by hand doesn't stop it, unless Connect On Demand is also
switched off on the device (Settings → VPN → (i)). A device can set its own `on-demand = true` or
`false` in `espresso.clients`, so, say, your phone connects always and the rest of the family's don't. `espresso.profile.dead-peer-detection` sets how often an idle device checks
the tunnel is still up, and so how soon it notices a restart: `"None"`, `"Low"` (every 30 minutes),
`"Medium"` (10, the default) or `"High"` (1).

`espresso.profile.kill-switch = true` makes devices send all traffic into the tunnel (iOS's
IncludeAllNetworks, iOS 14+), so nothing goes out directly while the VPN is down or reconnecting. The
trade-off: if the server is down, a device has no internet until you turn its VPN off. It needs a full
tunnel, so Espresso refuses to start with it and a split `network.routes`. By default the local network's
own traffic (printers, AirPlay) still bypasses the tunnel; `kill-switch-allow-lan = false` is stricter, at
the cost of reaching local devices only through the VPN. A device can set its own `kill-switch = true` or `false` in
`espresso.clients` too, e.g. on only for the one device that also has `on-demand = true`, so no device
is left blocked without reconnecting by itself.

`cellular-fallback = true` on an iPhone in `espresso.clients` (iOS's EnableFallback, iOS 13+; Macs don't
have it) has it open a second tunnel over cellular, for traffic Wi-Fi Assist moves there when the Wi-Fi is
poor. It uses cellular data. `espresso.profile.cellular-fallback` is the default for every device, off.

A device's page charts its roaming over the last 24 hours: each time it switched networks and the tunnel
followed, and each time it had to log in again instead, with how long the old tunnel had been silent.

All of these settings are in the profile, so reinstall each device's profile after changing them.

### Post-quantum protection

A device on iOS 18 or macOS 15 (or later) can use a second, post-quantum preshared key (a PPK, RFC 8784).
It is mixed into the session keys, so traffic someone records today can't be decrypted later, even with
a quantum computer. Generate one like a PSK and add it to the device's entry:

```hocon
{ id = "iphone", psk = "<key>", ppk = "<curl -u foobar http://localhost:8080/espresso/api/v1/psk>" }
```

Then reinstall that device's profile, which carries the PPK. A device with a PPK must use it, so it can't
be stripped off in transit; `ppk-required = false` lets it connect without while it still has an old
profile. The status page shows which connections are post-quantum.

### Adding a device

1. Generate a key: `curl -u foobar http://localhost:8080/espresso/api/v1/psk`.
2. Add `{ id = "<name>", psk = "<key>" }` to `espresso.clients` and restart.
3. Download its profile:
   `curl -u foobar -o iphone.mobileconfig http://localhost:8080/espresso/api/v1/clients/iphone/mobileconfig`
4. AirDrop the file to the phone. Install it under Settings → General → VPN & Device Management, then
   connect from Settings → VPN.

To revoke a device, delete its entry and restart.

### Disabling a device

Each device's page has an Enabled/Disabled switch. Disabling disconnects the device at once and refuses it, even with
the right keys, until you enable it again or Espresso restarts; nothing is saved. A disabled device is
marked Disabled on its page, on the Devices page and on the overview. Its activity log shows that it
was disabled, but not its own tries to reconnect; a login with the wrong key for it still shows as a
failed login. From a shell:

```
curl -u foobar -X PUT http://localhost:8080/espresso/api/v1/clients/iphone/disabled      # disable
curl -u foobar -X DELETE http://localhost:8080/espresso/api/v1/clients/iphone/disabled   # enable again
```

Espresso doesn't tell the device: it notices within its dead peer detection interval, or sooner on
its next packet. With the kill switch and Connect On Demand both on, a disabled device has no internet
at all until it's enabled again or Connect On Demand is turned off on it. Disabling the device you're
reading the page through ends your session, so enable it again from another device or from a shell
on the server (above).
The switch only works from a page opened at an IP address or `localhost`.

### Ports and privileges

iOS sends IKE to UDP 500, then moves to UDP 4500. On Linux, binding ports below 1024 needs root or
`CAP_NET_BIND_SERVICE`. Espresso needs no other privilege, so `tools/espresso.service` runs it as its own
unprivileged user, `espresso`, with only that capability (`AmbientCapabilities=CAP_NET_BIND_SERVICE`),
no-new-privileges, and a read-only view of the system apart from `/run/espresso`. Its files under
`/opt/espresso` stay owned by root, and `espresso.conf` is `root:espresso`, mode 0640. Alternatively,
bind high ports and have your router forward external UDP 500 → 15500 and 4500 → 14500.

## Licensing

Copyright (c) 2027 <a href="https://mark.koli.ch">Mark S. Kolich</a>.

All code in this project is freely available for use and redistribution under the
<a href="https://opensource.org/license/mit">MIT License</a>.

See [LICENSE](LICENSE) for details.
