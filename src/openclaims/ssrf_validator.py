import urllib.parse
import re
from typing import Optional
from .exceptions import SSRFValidationError


def parse_ipv4_to_uint32(host: str) -> Optional[int]:
    """
    Translates an IPv4 address string into a 32 bit unsigned integer.
    """
    if not re.match(r"^[0-9a-fA-FxX.]+$", host):
        return None

    parts = host.split(".")
    if len(parts) > 4:
        return None

    nums = []
    for part in parts:
        if not part:
            return None

        try:
            if part.lower().startswith("0x"):
                val = int(part, 16)
            elif part.startswith("0") and len(part) > 1 and re.match(r"^[0-7]+$", part):
                val = int(part, 8)
            elif re.match(r"^\d+$", part):
                val = int(part, 10)
            else:
                return None
        except ValueError:
            return None

        if val < 0:
            return None
        nums.append(val)

    if len(nums) == 4:
        if any(n > 255 for n in nums):
            return None
        return (
            (nums[0] << 24) | (nums[1] << 16) | (nums[2] << 8) | nums[3]
        ) & 0xFFFFFFFF
    elif len(nums) == 3:
        if nums[0] > 255 or nums[1] > 255 or nums[2] > 0xFFFF:
            return None
        return ((nums[0] << 24) | (nums[1] << 16) | nums[2]) & 0xFFFFFFFF
    elif len(nums) == 2:
        if nums[0] > 255 or nums[1] > 0xFFFFFF:
            return None
        return ((nums[0] << 24) | nums[1]) & 0xFFFFFFFF
    elif len(nums) == 1:
        if nums[0] > 0xFFFFFFFF:
            return None
        return nums[0] & 0xFFFFFFFF

    return None


def is_restricted_ipv4(ip32: int, allow_localhost: bool) -> tuple[bool, Optional[str]]:
    """Checks if a 32 bit IPv4 integer falls into restricted ranges."""
    p1 = (ip32 >> 24) & 0xFF
    p2 = (ip32 >> 16) & 0xFF

    if p1 == 127:
        return (not allow_localhost, "Loopback IP addresses are forbidden.")
    if p1 == 0:
        return (
            not allow_localhost,
            "Access to local/internal hostname '0.0.0.0' is forbidden.",
        )
    if p1 == 10:
        return (True, "Private IP ranges (10.x.x.x) are forbidden.")
    if p1 == 100 and 64 <= p2 <= 127:
        return (
            True,
            "Carrier Grade NAT IP ranges (100.64.x.x to 100.127.x.x) are forbidden.",
        )
    if p1 == 169 and p2 == 254:
        return (True, "Link local IP addresses are forbidden.")
    if p1 == 172 and 16 <= p2 <= 31:
        return (True, "Private IP ranges (172.16.x.x to 172.31.x.x) are forbidden.")
    if p1 == 192 and p2 == 168:
        return (True, "Private IP ranges (192.168.x.x) are forbidden.")
    if p1 >= 224:
        return (True, "Multicast and reserved IP ranges are forbidden.")

    return (False, None)


def is_restricted_ipv6(host: str, allow_localhost: bool) -> tuple[bool, Optional[str]]:
    """Checks if an IPv6 address string falls into restricted ranges."""
    clean = host.lower()
    if clean.startswith("[") and clean.endswith("]"):
        clean = clean[1:-1]

    if clean.startswith("::ffff:"):
        ipv4_part = clean[7:]
        if "." in ipv4_part:
            ip32 = parse_ipv4_to_uint32(ipv4_part)
            if ip32 is not None:
                return is_restricted_ipv4(ip32, allow_localhost)
        elif ":" in ipv4_part:
            parts = ipv4_part.split(":")
            if len(parts) == 2:
                try:
                    high = int(parts[0], 16)
                    low = int(parts[1], 16)
                    ip32 = ((high << 16) | low) & 0xFFFFFFFF
                    return is_restricted_ipv4(ip32, allow_localhost)
                except ValueError:
                    pass

    if (
        clean in ("::1", "::")
        or re.match(r"^0*(:0*)*:0*1$", clean)
        or re.match(r"^0*(:0*)*$", clean)
    ):
        return (not allow_localhost, "IPv6 Loopback addresses are forbidden.")

    first_group = clean.split(":")[0]
    if first_group:
        try:
            val = int(first_group, 16)
            if val >> 9 == 0x7E:
                return (True, "IPv6 Unique Local addresses (fc00::/7) are forbidden.")
            if val >> 6 == 0x3FA:
                return (True, "IPv6 Link local addresses (fe80::/10) are forbidden.")
        except ValueError:
            pass

    return (False, None)


def validate_issuer_url(url_str: str, allow_localhost: bool = False) -> None:
    """
    Validates an issuer URL to prevent Server Side Request Forgery attacks.
    Raises SSRFValidationError if the URL is dangerous or invalid.
    """
    try:
        parsed_url = urllib.parse.urlparse(url_str)
    except Exception:
        raise SSRFValidationError(f"SSRF Prevention: Invalid URL format '{url_str}'.")

    protocol = parsed_url.scheme.lower()
    if protocol not in ("http", "https"):
        raise SSRFValidationError(
            f"SSRF Prevention: Unsupported protocol '{
                protocol
            }:'. Only HTTP and HTTPS are allowed."
        )

    hostname = parsed_url.hostname
    if not hostname:
        raise SSRFValidationError(
            "SSRF Prevention: Issuer URL must contain a valid hostname."
        )

    hostname = hostname.lower()

    while hostname.endswith("."):
        hostname = hostname[:-1]

    if not hostname:
        raise SSRFValidationError(
            "SSRF Prevention: Issuer URL must contain a valid hostname."
        )

    if hostname in ("169.254.169.254", "metadata.google.internal"):
        raise SSRFValidationError(
            "SSRF Prevention: Access to cloud metadata services is strictly forbidden."
        )

    if (
        hostname == "localhost"
        or hostname.endswith(".localhost")
        or hostname.endswith(".local")
        or hostname.endswith(".internal")
    ):
        if (
            not allow_localhost
            or hostname.endswith(".local")
            or hostname.endswith(".internal")
        ):
            raise SSRFValidationError(
                f"SSRF Prevention: Access to local/internal hostname '{
                    hostname
                }' is forbidden."
            )
        return

    unbracketed_host = (
        hostname[1:-1]
        if hostname.startswith("[") and hostname.endswith("]")
        else hostname
    )

    ip32 = parse_ipv4_to_uint32(unbracketed_host)
    if ip32 is not None:
        restricted, reason = is_restricted_ipv4(ip32, allow_localhost)
        if restricted:
            raise SSRFValidationError(f"SSRF Prevention: {reason}")
        return

    if ":" in unbracketed_host:
        restricted, reason = is_restricted_ipv6(unbracketed_host, allow_localhost)
        if restricted:
            raise SSRFValidationError(f"SSRF Prevention: {reason}")
        return
