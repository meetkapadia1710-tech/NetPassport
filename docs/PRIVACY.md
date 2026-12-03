# NetPassport privacy

## ASN lookup

The client asks the configured NetPassport probe for ASN information. The
probe uses the TCP peer address and masks it to an IPv4 `/24` or IPv6
`/48` before making a Team Cymru DNS query. IPv4 queries use a zero in the
last octet. IPv6 queries omit all host nibbles. DNS receives the network
prefix and Team Cymru receives a separate query for the ASN's name and
registry country. [Team Cymru DNS zones](https://www.team-cymru.com/ip-asn-mapping)

The probe never logs or stores the full client address. It caches successful
ASN results in memory by the masked prefix for up to 24 hours. The probe uses
the direct peer address, ignores forwarding headers, and skips public DNS
lookups for loopback and private addresses. If the probe or resolver is
unreachable, the network is private, or there is no single known ASN, the
client reports ASN `unknown` and skips the check.

The probe returns three fields to the client: the ASN number, ASN name, and
registry country. Only the ASN number or `unknown` goes into the ASN part
of the upload payload. To see this part of the consent preview, run
`netpassport scan --probe localhost --preview-upload`. The preview reads:

> The probe looks up your ISP network. Your IP is not stored. Team Cymru
> receives only your network prefix.

The upload consent screen shows this disclosure alongside the exact
request body and destination. The `--preview-upload` option shows the ASN
portion by itself.

## Scan intake

The backend accepts the ASN number or `unknown`, the salted network hash,
an optional label, and allowlisted measurements. It rejects raw identifiers,
free-form check errors, and stray fields, including fields inside traceroute
hops. Public reports omit the network hash. For rate limiting, Redis keeps an
expiring keyed digest of the connection address. API access logs are disabled
and forwarding headers do not supply the rate-limit address.

## Local queue and network keys

The client stores consented pending payloads in a local SQLite file until
the backend accepts or rejects them. A queued payload is tied to its original
API URL and appears in the next upload consent preview for that API.

On Windows, the client can use the connected Wi-Fi name and the gateway MAC
from the local neighbor cache as input to an HMAC-SHA-256 network key. The
raw values stay in memory during key derivation. The installation salt is
random and stored locally. A deployment can share a 32-byte hexadecimal
secret via `NETPASSPORT_NETWORK_SALT` to group matching networks across
installations. If the device has no usable network identifier, the key is
specific to the scan.
