# Reference of all settings

The configuration is one file in the format [TOML](https://toml.io). `[name]` is a section that exists once. `[[name]]` is an entry, of which there can be many. The [user manual](manual.md) explains what the settings are for, with examples.

- Unknown settings are errors, so that a typing mistake is noticed.
- "–" under "Default" means that the setting is empty or off. **Needed** means that the entry does not work without it.
- Addresses with a port look like `192.168.1.2:53` or `[2001:db8::2]:53`.
- A name can be written as `example.com` (only this name) or `||example.com^` (with all names below it) where "pattern" is mentioned.
- Files with secrets must be readable for the user `pacod-gate`, and must not be in `/var/lib/pacod-gate`.

[server](#server) · [upstream](#upstream) · [encrypted](#encrypted) · [group](#group) · [list](#list) · [updates](#updates) · [rule](#rule) · [zone](#zone) · [record](#record) · [redirect](#redirect) · [protection](#protection) · [detection](#detection) · [bypass](#bypass) · [log](#log) · [devices](#devices) · [receiver](#receiver) · [oidc](#oidc) · [dhcp](#dhcp) · [gateway](#gateway) · [url_rule](#url_rule) · [bundle](#bundle) · [follow](#follow)

## server

`[server]`: the DNS server and the web UI.

| Setting | Default | Meaning |
| --- | --- | --- |
| `listen` | `["0.0.0.0:53", "[::]:53"]` | Addresses on which it answers DNS |
| `api` | – | Addresses of web UI and API, over HTTPS. Empty: only the command line on the machine can change something |
| `api_names` | – | Names under which people open the web UI, at most 16. Its addresses always work |
| `clients` | – | Networks that may ask. Empty: all private networks |
| `block_answer` | `"null"` | Answer to blocked names, see below |
| `block_address` | – | One or two addresses for `address` and `address-v4` |
| `cache_mb` | `4` | Memory for stored answers, in MB |
| `rate` | `1000` | Most queries per second for each device and thread; `0` is no limit |
| `workers` | `0` | Threads; `0` chooses by the number of processor cores |
| `dnssec` | `true` | Checks the signatures of answers |
| `trust_anchors` | – | Other keys than those of the root zone, as DS or DNSKEY records |
| `time_servers` | `["pool.ntp.org", "ntp.ubuntu.com"]` | Names that a device with a wrong clock may look up |

| `block_answer` | Query for IPv4 | Query for IPv6 |
| --- | --- | --- |
| `null` | `0.0.0.0` | `::` |
| `nodata` | No address | No address |
| `nxdomain` | The name does not exist | The name does not exist |
| `address` | Your address | Your address |
| `address-v4` | Your address | No address |

## upstream

`[[upstream]]`: servers that answer what pacod-gate does not know itself.

| Setting | Default | Meaning |
| --- | --- | --- |
| `url` | **Needed** | `tls://9.9.9.9`, `https://9.9.9.9/dns-query`, `quic://9.9.9.9`, or without encryption `udp://9.9.9.9` |
| `name` | – | The name in its certificate. Without it, the address must be in the certificate |
| `ca` | – | Certificate authorities of a server of your own, as PEM text. They replace those of the system |

## encrypted

`[encrypted]`: encrypted DNS for your devices. The certificate is in `/var/lib/pacod-gate/tls`.

| Setting | Default | Meaning |
| --- | --- | --- |
| `tls` | – | Addresses for DNS over TLS, usually with port 853 |
| `https` | – | Addresses for DNS over HTTPS, usually with port 443. The path is `/dns-query` |
| `quic` | – | Addresses for DNS over QUIC, usually with port 853 |
| `name` | – | The name in the certificate. Needed if `announce` is on |
| `announce` | `true` | Tells devices that ask without encryption about these addresses |

## group

`[[group]]`: devices with the same rules. The group `default` always exists.

| Setting | Default | Meaning |
| --- | --- | --- |
| `name` | **Needed** | 1 to 40 of the characters `a–z`, `0–9`, `-` and `_` |
| `clients` | – | Addresses, networks, `mac:<address>`, `host:<name>` or `if:<interface>` |
| `lists` | – | Names of the lists that count for the group |
| `default` | `"allow"` | For names on no list. `block` makes a strict group: only what is allowed works |
| `block_answer` | as in `[server]` | Answer to blocked names |
| `safe_search` | `false` | Filtered search at Google, Bing and DuckDuckGo |
| `youtube` | – | `moderate` or `strict` |
| `url_inspection` | `false` | The URL gateway may read connections of these devices to hosts with a `[[url_rule]]` |

## list

`[[list]]`: a list that is loaded from the internet. It counts only for groups that name it. At most 64.

| Setting | Default | Meaning |
| --- | --- | --- |
| `name` | **Needed** | As for a group |
| `url` | **Needed** | Its address, with `https://` |
| `action` | **Needed** | `block` or `allow` |
| `private` | `false` | The provider is in your own network |
| `alert` | – | `notice`, `warning` or `error`: tells the receivers when a device asks for a name on it |

## updates

`[updates]`: when lists are loaded.

| Setting | Default | Meaning |
| --- | --- | --- |
| `lists` | `"Sun 03:00"` | `Mon` to `Sun` or `daily` with a time, or `off`. Local time, with a random delay of up to an hour |
| `ca_file` | – | File with the certificate authorities for the providers, instead of those of the system |
| `protected` | – | Patterns that no list can block |

## rule

`[[rule]]`: your own rules. They come before lists, and a rule that allows wins over one that blocks.

| Setting | Default | Meaning |
| --- | --- | --- |
| `match` | **Needed** | A pattern, or a regular expression between slashes. Write it between single quotes: `'/^ads[0-9]+\./'` |
| `action` | **Needed** | `block` or `allow` |
| `groups` | all | Names of groups |
| `answer` | as for the group | For `block`: a value as for `block_answer`, `refused`, `drop` (no answer at all), or an address |
| `types` | all | Only with a regular expression: types of queries, such as `["AAAA"]` |
| `invert` | `false` | Only with a regular expression: applies to everything that does not match |

## zone

`[[zone]]`: names of your own network, which are never sent to the internet.

| Setting | Default | Meaning |
| --- | --- | --- |
| `name` | **Needed** | For example `home.arpa` or `internal`, but not below `local` |
| `reverse` | – | Networks for which addresses also lead to names |
| `groups` | all | Groups that see the zone |
| `hidden` | `"nxdomain"` | What the other groups get: `nxdomain` (the name does not exist) or `public` (the answer of the internet) |
| `forward` | – | Address of another server that knows the zone |
| `dhcp` | `false` | Contains the names of devices with an address from the DHCP server. Only for one zone |

## record

`[[record]]`: a name of your own.

| Setting | Default | Meaning |
| --- | --- | --- |
| `name` | **Needed** | The complete name |
| `type` | **Needed** | `A`, `AAAA`, `CNAME`, `PTR`, `SRV`, `MX`, `TXT`, `CAA` or `NAPTR` |
| `data` | **Needed** | As in a zone file, for example an address |
| `ttl` | `300` | How long devices remember it, in seconds; at most a week |

## redirect

`[[redirect]]`: leads a name somewhere else.

| Setting | Default | Meaning |
| --- | --- | --- |
| `match` | **Needed** | A pattern |
| `to` | **Needed** | A name, an address, or an IPv4 and an IPv6 address with a space between them |
| `groups` | all | Names of groups |

## protection

`[protection]`: protection against harmful answers, and special names.

| Setting | Default | Meaning |
| --- | --- | --- |
| `rebinding` | `true` | Refuses private addresses in answers from the internet |
| `private_names` | – | Names, with everything below, that may lead to private addresses |
| `block_networks` | – | Networks whose addresses are refused in answers |
| `firefox_canary` | `true` | Tells Firefox not to choose another DNS server on its own |
| `private_relay` | `true` | Tells Apple devices that iCloud Private Relay is not available here |

## detection

`[detection]`: suspicious devices. Needs `log.level = "full"`. Nothing is blocked because of it.

| Setting | Default | Meaning |
| --- | --- | --- |
| `tunnels` | `true` | Looks for devices that send data through DNS |
| `generated` | `true` | Looks for devices that ask for many invented domains |
| `ignore` | – | Names, with everything below, that are never suspicious |

## bypass

`[bypass]`: rules for a firewall against other DNS servers. They count only after `pacod-gate firewall activate`.

| Setting | Default | Meaning |
| --- | --- | --- |
| `interfaces` | – | Interfaces to the devices. Empty: no rules |
| `except` | – | Addresses and networks for which nothing applies |
| `plain` | `"redirect"` | DNS without encryption to other servers: `redirect` (this machine answers), `block` or `off` |
| `encrypted` | `true` | Blocks DNS over TLS and QUIC to other servers |
| `known_servers` | `true` | Blocks HTTPS to well-known servers for DNS over HTTPS |
| `servers` | – | Further addresses and networks of such servers |

## log

`[log]`: the query log.

| Setting | Default | Meaning |
| --- | --- | --- |
| `level` | `"full"` | `full`, `no-domains`, `no-clients`, `anonymous`, `counters` or `off` |
| `days` | `7` | How long it is kept |
| `max_mb` | `500` | Most space for it, in MB |

## devices

`[devices]`: the overview of devices, made from the query log.

| Setting | Default | Meaning |
| --- | --- | --- |
| `days` | `30` | How long a device stays after its last query; `0` keeps no overview |

## receiver

`[[receiver]]`: who gets alerts. At most 8. Each has `url` or `url_file`.

| Setting | Default | Meaning |
| --- | --- | --- |
| `name` | **Needed** | Its name in messages |
| `url` | – | Syslog with `udp://`, `tcp://` or `tls://`, host and port; or a webhook with `https://` |
| `url_file` | – | File with the address of a webhook, because such an address often is a secret |
| `token_file` | – | File with the token that a webhook asks for |
| `ca` | – | Certificate authorities of the receiver, as PEM text |
| `private` | `false` | The receiver is in your own network |
| `level` | `"warning"` | The least important messages it gets: `notice`, `warning` or `error` |
| `queries` | `false` | Syslog only: also the query log |
| `audit` | `false` | Also the audit log, without the details of a change |

With `queries` or `audit`, `udp://` and `tcp://` need `private = true`, because they are not encrypted.

## oidc

`[oidc]`: [single sign-on](manual.md#single-sign-on).

| Setting | Default | Meaning |
| --- | --- | --- |
| `issuer` | **Needed** | Address of the provider, exactly as the provider writes it |
| `client_id` | **Needed** | Name of pacod-gate at the provider |
| `secret_file` | – | File with the secret for the provider |
| `second_factor` | **Needed** | The value with which the provider confirms a second factor, or `trust-provider` |
| `ca` | – | Certificate authorities of the provider, as PEM text |
| `private` | `false` | The provider is in your own network |

## dhcp

`[[dhcp]]`: the [DHCP server](manual.md#dhcp-server), one entry for each interface.

| Setting | Default | Meaning |
| --- | --- | --- |
| `interface` | **Needed** | For example `eth0`. It needs a fixed address |
| `range` | **Needed** | First and last address for devices |
| `router` | – | The router for the devices. Without it, they reach only their own network |
| `lease` | `"24h"` | How long an address belongs to a device, such as `30m`, `24h` or `7d` |
| `known_only` | `false` | Only devices with a fixed address get one |
| `rapid_commit` | `false` | Addresses with one question instead of two. Only if there is no other DHCP server |
| `with_others` | `false` | Gives addresses although another DHCP server answers |
| `ipv6` | `false` | Tells devices the DNS server over IPv6 too |
| `dns` | this machine | Other DNS servers. Devices then go around the filter |
| `domain` | the zone with `dhcp = true` | Where devices search for short names |
| `ntp` | – | Time servers |
| `option` | – | Further options: `{ number = 66, text = "…" }`, or `addresses` or `hex` instead of `text` |

`[[dhcp.fixed]]` below it: a device that always gets the same address.

| Setting | Default | Meaning |
| --- | --- | --- |
| `mac` or `id` | **Needed** | Its network card, or the identifier that it sends |
| `address` | **Needed** | The address, also outside of the range |
| `name` | – | Its name |
| `group` | – | Its group for filtering |

## gateway

`[gateway]`: the [URL gateway](manual.md#url-gateway).

| Setting | Default | Meaning |
| --- | --- | --- |
| `listen` | **Needed** | One IPv4 address, one IPv6 address or both, with port 443 |
| `plain` | the same with port 80 | Where requests without encryption are sent on to HTTPS |
| `ca_file` | – | File with the certificate authorities of the real servers, instead of those of the system |
| `no_inspection` | – | Patterns of hosts that the gateway never looks at |

## url_rule

`[[url_rule]]`: rules for addresses of websites, which the URL gateway carries out. At most 200 hosts.

| Setting | Default | Meaning |
| --- | --- | --- |
| `host` | **Needed** | A pattern |
| `path` | every path | `/folder/*.exe` or `/folder/**`. `*` is a part of one folder, `**` is everything |
| `regex` | – | A regular expression for the path, instead of `path` |
| `query` | – | Parameters that must all be there: `name` or `name=value` |
| `methods` | all | Such as `["GET", "POST"]` |
| `action` | **Needed** | `allow`, `block`, `redirect` (the browser goes elsewhere) or `reroute` (another server answers) |
| `to` | – | Needed for `redirect` (an address) and `reroute` (only `https://` and the server) |
| `status` | `302` | For `redirect`: `302` or `307` |
| `fallback` | `"block"` | For the whole host, where the gateway cannot look: `block` or `allow` |
| `groups` | all | Names of groups |
| `keep_login` | `false` | For `reroute`: the other server also gets cookies and logins |
| `private` | `false` | For `allow` and `reroute`: the server is in your own network |

## bundle

`[bundle]`: other [instances](manual.md#several-instances) may follow this one.

| Setting | Default | Meaning |
| --- | --- | --- |
| `serve` | `false` | Whether they may |

## follow

`[follow]`: this instance takes the policy of another one, the leader.

| Setting | Default | Meaning |
| --- | --- | --- |
| `url` | **Needed** | Address of the leader's API, with a port if it is not 443 |
| `leader` | **Needed** | What `pacod-gate bundle key` shows at the leader |
| `token_file` | **Needed** | File with an app password of the leader for the role `instance` |
| `ca` | – | The certificate of the leader or of its authority, as PEM text |
| `private` | `false` | The leader is in your own network |
