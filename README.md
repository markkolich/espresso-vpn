# espresso-vpn

Espresso is a self-hosted IKEv2 VPN server, written in Java, that works with the VPN client built into
iOS and macOS (Settings → VPN). No app needed.

Espresso speaks standard IPsec: IKEv2 negotiates keys, and every packet between the phone and the server
is encrypted and authenticated with ESP (AES-256-GCM). What's different is *where* that happens. Most
Linux VPN servers hand the negotiated keys to the kernel's built-in IPsec (XFRM), which encrypts packets.
Espresso does the ESP encryption itself, in Java. It also gets tunnel traffic onto your network itself,
through a small userspace network stack that turns each connection from the phone into an ordinary
socket from the server. That's what "userspace" means here: there's no kernel IPsec, TUN device, routing
or firewall setup. The only privilege it needs is binding UDP 500 and 4500, and it ships as a single
runnable JAR.

It has been tested end to end against strongSwan: connect, ping, DNS, HTTPS, Child and IKE SA rekeys
with PFS, and disconnect.

## Building

Requires JDK 21+ and Maven 3.6.3+.

    mvn clean package

This compiles, runs the tests, Checkstyle and PMD, and produces `dist/espresso-vpn-0.1-runnable.jar`.

## Running

    java -Dconfig.file=/path/to/espresso.conf -jar dist/espresso-vpn-0.1-runnable.jar

The HTTP admin API listens on http://localhost:8080/espresso (`--host` and `--port` change it):

| | |
|---|---|
| `GET /espresso/` | status page: connected clients, tunnels, counters (refreshes every 10s) |
| `GET /espresso/api/v1/status` | listeners and counters |
| `GET /espresso/api/v1/sas` | connected clients: virtual IPs, algorithms, traffic |
| `GET /espresso/api/v1/psk` | a new random pre-shared key for a new client |
| `GET /espresso/api/v1/clients` | configured client ids (never keys) |
| `GET /espresso/api/v1/clients/{id}/mobileconfig` | the client's iOS/macOS profile |

The profile contains the client's key, which is why the admin API listens on localhost only by default.
VPN clients can't reach the server's localhost through the tunnel either.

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
    pool = "192.168.3.0/24"         # phones get .2 and up; .1 is the gateway
    dns = "192.168.1.10:53"         # where DNS from phones is forwarded
  }

  clients = [
    { id = "iphone", psk = "<curl http://localhost:8080/espresso/api/v1/psk>" }
  ]
}
```

### Choosing the encryption

Profiles ask for AES-256-GCM by default. On a server without AES instructions, such as a Raspberry Pi,
ChaCha20-Poly1305 is usually much faster. Measure on the server itself:

    java tools/CryptoBench.java

If ChaCha20-Poly1305 wins, set `espresso.profile.encryption = "ChaCha20Poly1305"` and reinstall each
device's profile. Espresso accepts both either way. For the full 4 MiB UDP socket buffers on Linux,
raise `net.core.rmem_max` and `net.core.wmem_max` to at least 4194304.

### Adding a device

1. Generate a key: `curl http://localhost:8080/espresso/api/v1/psk`.
2. Add `{ id = "<name>", psk = "<key>" }` to `espresso.clients` and restart.
3. Download its profile:
   `curl -o iphone.mobileconfig http://localhost:8080/espresso/api/v1/clients/iphone/mobileconfig`
4. AirDrop the file to the phone. Install it under Settings → General → VPN & Device Management, then
   connect from Settings → VPN.

To revoke a device, delete its entry and restart.

### Ports and privileges

iOS sends IKE to UDP 500, then moves to UDP 4500. On Linux, binding ports below 1024 needs root or
`CAP_NET_BIND_SERVICE`. `tools/espresso.service` runs Espresso as root, like the other services on the
Pi. To run it unprivileged instead, add `User=`, `Group=` and `AmbientCapabilities=CAP_NET_BIND_SERVICE`
to the unit. Espresso needs no other privilege. Alternatively, bind high ports and have your router
forward external UDP 500 → 15500 and 4500 → 14500.

## Licensing

Copyright (c) 2026 <a href="https://mark.koli.ch">Mark S. Kolich</a>.

All code in this project is freely available for use and redistribution under the
<a href="http://opensource.org/comment/991">MIT License</a>.

See [LICENSE](LICENSE) for details.
