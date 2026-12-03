import asyncio
import ipaddress
import re
import sys
from contextlib import suppress
from dataclasses import dataclass

DEFAULT_ROUTE = re.compile(
    r"^[ \t]*0\.0\.0\.0[ \t]+0\.0\.0\.0[ \t]+"
    r"([\d.]+)[ \t]+[\d.]+[ \t]+(\d+)[ \t]*$",
    re.MULTILINE,
)
WIFI_FIELD = re.compile(
    r"^[ \t]*(State|Band|Channel|Signal|Radio[ \t]+type)[ \t]*:[ \t]*([^\r\n]*)",
    re.MULTILINE | re.IGNORECASE,
)


@dataclass(frozen=True)
class CommandResult:
    code: int
    output: str


async def run_command(*args: str) -> CommandResult:
    process = await asyncio.create_subprocess_exec(
        *args,
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.STDOUT,
    )
    try:
        output, _ = await process.communicate()
    except asyncio.CancelledError:
        if process.returncode is None:
            with suppress(ProcessLookupError):
                process.kill()
        await process.wait()
        raise
    assert process.returncode is not None
    encoding = "oem" if sys.platform == "win32" else "utf-8"
    return CommandResult(process.returncode, output.decode(encoding, errors="replace"))


def default_gateway(output: str) -> str | None:
    candidates: list[tuple[int, str]] = []
    for gateway, metric in DEFAULT_ROUTE.findall(output.replace("\r", "")):
        try:
            address = ipaddress.IPv4Address(gateway)
        except ipaddress.AddressValueError:
            continue
        if not (address.is_unspecified or address.is_loopback or address.is_multicast):
            candidates.append((int(metric), str(address)))
    return min(candidates, key=lambda route: route[0])[1] if candidates else None


def ping_replied(output: str) -> bool:
    return re.search(r"\bTTL\s*[=:]\s*\d+\b", output, re.IGNORECASE) is not None


@dataclass(frozen=True)
class WifiDetails:
    band_ghz: float | None
    channel: int | None
    signal_pct: int | None


def wifi_number(field: str, pattern: str, upper: int) -> int | None:
    match = re.fullmatch(pattern, field)
    if match is None:
        return None
    value = int(match[1])
    return value if 0 <= value <= upper else None


def wifi_details(fields: dict[str, str]) -> WifiDetails:
    channel = wifi_number(fields.get("channel", ""), r"([1-9]\d{0,2})", 233)
    signal = wifi_number(fields.get("signal", ""), r"(\d{1,3})\s*%", 100)
    band_text = fields.get("band", "").replace(",", ".")
    band_match = re.fullmatch(r"(2\.4|5|6)(?:\.0)?\s*ghz", band_text)
    band = float(band_match[1]) if band_match else None
    radio = fields.get("radio type", "")
    if band is None:
        if radio in {"802.11a", "802.11ac"}:
            band = 5.0
        elif radio in {"802.11b", "802.11g"}:
            band = 2.4
        elif radio == "802.11n" and channel is not None:
            band = 2.4 if channel <= 14 else 5.0
    return WifiDetails(band, channel, signal)


def parse_wifi(output: str) -> WifiDetails | None:
    interfaces: list[WifiDetails] = []
    fields: dict[str, str] = {}
    for raw_name, value in WIFI_FIELD.findall(output):
        name = " ".join(raw_name.lower().split())
        if name == "state":
            if fields.get("state") == "connected":
                interfaces.append(wifi_details(fields))
            fields = {}
        fields[name] = value.strip().lower()
    if fields.get("state") == "connected":
        interfaces.append(wifi_details(fields))
    return max(
        interfaces,
        key=lambda wifi: wifi.signal_pct if wifi.signal_pct is not None else -1,
        default=None,
    )
