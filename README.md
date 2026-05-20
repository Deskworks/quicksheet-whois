# quicksheet-whois

A [QuickSheet](https://github.com/cemheren/QuickSheet) extension that shows **WHOIS domain and IP information** directly on your desktop wallpaper.

Type `whois: github.com` in any cell to see registrar, status, expiry date, and nameservers — updated automatically and cached for 1 hour.

## Features

- 🔍 Domain WHOIS — registrar, status, creation/expiry dates, nameservers
- 🌐 IP WHOIS — network name, org, country, CIDR block, abuse contact
- 🔴🟠🟡🟢 Expiry urgency indicators (< 30d / < 90d / < 365d / OK)
- ↪ Automatic referral following (queries the right TLD WHOIS server)
- ⚡ 1-hour cache — minimal WHOIS server load
- 🔒 Zero NuGet dependencies — pure .NET 9 BCL TCP sockets

## Usage

```
whois: github.com          # domain lookup
whois: 8.8.8.8             # IP lookup
whois: example.org         # any TLD supported
whois: linux.dev           # Google-run .dev TLD
```

## Output

**Domain example:**
```
🔍 WHOIS: github.com
  Registrar : MarkMonitor Inc.
  Status    : 🟢 clientTransferProhibited
  Created   : 2007-10-09
  Expires   : 2026-10-09 (🟡 142d left)
  NS        : dns1.p08.nsone.net, dns2.p08.nsone.net, ...
  Updated 05:09 UTC  (1h cache)
```

**IP example:**
```
🌐 IP WHOIS: 8.8.8.8
  Network : GOGL
  Org     : Google LLC
  Country : US
  CIDR    : 8.8.8.0/24
  Reg.    : 2023-12-28
  Abuse   : network-abuse@google.com
```

## Supported TLDs

Direct WHOIS server routing for: `.com`, `.net`, `.org`, `.io`, `.co`, `.dev`, `.app`, `.uk`, `.de`, `.fr`, `.nl`, `.eu`, `.au`, `.ca`, `.jp`, `.cn`, `.ru`, `.br`, `.in`, `.us`, `.info`, `.biz`, `.tech`, `.ai`, `.me`, `.tv`

Unknown TLDs are routed through IANA WHOIS, which provides referrals for most ccTLDs.

## Installation

In QuickSheet, type in any cell:

```
ext: github:Deskworks/quicksheet-whois
```

QuickSheet clones the repo and wires it up automatically.

## Related extensions

- [quicksheet-ssl](https://github.com/Deskworks/quicksheet-ssl) — SSL certificate expiry
- [quicksheet-dns](https://github.com/Deskworks/quicksheet-dns) — DNS record lookup
- [quicksheet-ipinfo](https://github.com/Deskworks/quicksheet-ipinfo) — IP geolocation
- [quicksheet-health](https://github.com/Deskworks/quicksheet-health) — HTTP endpoint health

Together these form a complete **network toolkit on your wallpaper**.
