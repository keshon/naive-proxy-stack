# Clients

The helper writes `clients/NAME/naive.json` and `clients/NAME/share-link.txt`, both
containing credentials. Run `sh stack.sh user link NAME` to display that person's
link. Transfer it privately. The JSON is the upstream NaïveProxy command-
line configuration; the share link uses `naive+https://` for compatible GUI clients.
Import support can vary by client release; use manual entry when needed.

## Desktop

Use [v2rayN releases](https://github.com/2dust/v2rayN/releases), which supports the
NaïveProxy core. Install or update that core through the client's supported
mechanism, then import `share-link.txt` or add a NaïveProxy profile manually:

- Server: your `NAIVE_DOMAIN` value.
- Port: `443`.
- Transport: HTTPS / HTTP2, with certificate verification enabled.
- Username and password: embedded in that person's private client export.

Select the profile and enable the appropriate proxy or TUN mode. System proxy
mode only covers applications that honor the system proxy. Whole-device and UDP
behavior depend on the client; this server recipe is a TCP stream proxy, not a
promise of arbitrary IP or UDP tunneling.

Alternatively download the current [upstream NaïveProxy binary](https://github.com/klzgrad/naiveproxy/releases),
place the JSON alongside it and run:

```sh
naive clients/default/naive.json
```

On Windows the executable is `naive.exe`; use the actual path to the transferred
JSON. It listens only on `127.0.0.1:1080` as a SOCKS5 proxy.
Use your own account name in place of `default`. The original top-level exports
remain available for the default account on existing installations.

## Android

The [upstream project](https://github.com/klzgrad/naiveproxy#download-naïveproxy)
links Exclave, husi and NekoBox as Android integrations. Install a compatible
client and its NaïveProxy plugin where required. Obtain downloads from those
project links, not an unrelated app with the same name.

Import the share link, or enter the same hostname, port and credentials manually.
Use HTTPS rather than QUIC for this stack, then enable Android VPN mode and grant
the system VPN permission. HAPP's documented protocol list does not include
NaïveProxy; this project does not generate a HAPP-compatible alternative.

## Verification

With the upstream client running on local SOCKS port 1080:

```sh
curl --fail --proxy socks5h://127.0.0.1:1080 https://example.com/
curl --fail --proxy socks5h://127.0.0.1:1080 https://api.ipify.org
```

The first checks an authenticated tunnel to an external HTTPS site. The second
should return your VPS's public exit IP; the third-party service sees that IP.
Use your own endpoint instead if preferred. `socks5h` asks the proxy side to
resolve destination hostnames. Test from each network where you need access.

Also disconnect the profile and verify the selected client's intended failure
behavior. A browser loading the public website alone does not test the proxy.
