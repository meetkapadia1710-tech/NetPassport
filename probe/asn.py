import asyncio
import ipaddress
import re
from collections import OrderedDict
from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from time import monotonic

MAX_ASN = 4_294_967_295
ORIGIN_FIELD = re.compile(r"[0-9]{1,10}(?:\s+[0-9]{1,10})*")
CACHE_TTL = 24 * 60 * 60
CACHE_CAPACITY = 4096
Prefix = ipaddress.IPv4Network | ipaddress.IPv6Network
TxtResolver = Callable[[str], Awaitable[list[str]]]


def parse_origin_txt(text: str) -> tuple[int, ...]:
    """Return the distinct origin ASNs without retaining the reported prefix."""
    txt = text.strip()
    if txt.startswith('"') and txt.endswith('"'):
        txt = txt[1:-1].strip()
    fields = txt.split("|")
    if len(fields) != 5 or ORIGIN_FIELD.fullmatch(fields[0].strip()) is None:
        return ()
    origins = tuple(dict.fromkeys(int(value) for value in fields[0].split()))
    return origins if all(0 < asn < MAX_ASN for asn in origins) else ()


@dataclass(frozen=True)
class AsnInfo:
    asn: int
    asn_name: str
    country: str


def parse_asn_txt(text: str, expected: int) -> AsnInfo | None:
    fields = [field.strip() for field in text.strip().strip('"').split("|", maxsplit=4)]
    if len(fields) != 5:
        return None
    number, country, _, _, name = fields
    if (
        number == str(expected)
        and re.fullmatch(r"[A-Z]{2}", country)
        and name.isprintable()
        and len(name) <= 256
    ):
        return AsnInfo(expected, name, country)
    return None


def client_prefix(host: str, *, public_only: bool = True) -> Prefix | None:
    try:
        address = ipaddress.ip_address(host)
    except ValueError:
        return None
    if isinstance(address, ipaddress.IPv6Address) and address.ipv4_mapped is not None:
        address = address.ipv4_mapped
    if address.is_unspecified or address.is_multicast:
        return None
    if public_only and (not address.is_global or address.is_reserved):
        return None
    bits = 24 if address.version == 4 else 48
    return ipaddress.ip_network((address, bits), strict=False)


def origin_name(prefix: Prefix) -> str:
    address = prefix.network_address
    if isinstance(address, ipaddress.IPv4Address):
        reverse = address.reverse_pointer.removesuffix(".in-addr.arpa")
        return f"{reverse}.origin.asn.cymru.com"
    nibbles = address.exploded.replace(":", "")[:12]
    return f"{'.'.join(reversed(nibbles))}.origin6.asn.cymru.com"


class AsnLookup:
    def __init__(
        self, resolve: TxtResolver | None, clock: Callable[[], float] = monotonic
    ) -> None:
        self._resolve = resolve
        self._clock = clock
        self._cache: OrderedDict[Prefix, tuple[float, AsnInfo, asyncio.TimerHandle]] = (
            OrderedDict()
        )

    def _forget(self, prefix: Prefix) -> None:
        entry = self._cache.pop(prefix, None)
        if entry is not None:
            entry[2].cancel()

    async def lookup(self, prefix: Prefix | None) -> AsnInfo | None:
        if self._resolve is None or prefix is None:
            return None
        # Enforce aggregation again at the DNS boundary before keeping or sending a key.
        bits = 24 if prefix.version == 4 else 48
        if prefix.prefixlen != bits:
            return None

        cached = self._cache.get(prefix)
        if cached is not None:
            expires, value, _ = cached
            if self._clock() < expires:
                self._cache.move_to_end(prefix)
                return value
            self._forget(prefix)

        try:
            async with asyncio.timeout(2.5):
                records = await self._resolve(origin_name(prefix))
                origins = {
                    asn for record in records for asn in parse_origin_txt(record)
                }
                if len(origins) != 1:
                    return None
                number = origins.pop()
                details = await self._resolve(f"as{number}.asn.cymru.com")
        except (OSError, ValueError):
            return None
        names = {
            info
            for text in details
            if (info := parse_asn_txt(text, number)) is not None
        }
        if len(names) != 1:
            return None
        info = names.pop()
        self._forget(prefix)
        expiry = asyncio.get_running_loop().call_later(CACHE_TTL, self._forget, prefix)
        self._cache[prefix] = (self._clock() + CACHE_TTL, info, expiry)
        if len(self._cache) > CACHE_CAPACITY:
            _, (_, _, evicted_expiry) = self._cache.popitem(last=False)
            evicted_expiry.cancel()
        return info
