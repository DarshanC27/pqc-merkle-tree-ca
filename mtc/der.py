"""The few DER rules that this project needs: writing a certificate, and reading one strictly."""
import calendar
import time

BOOL, INT, BITS, OCTETS, OID, REL_OID, UTC, GENERALIZED, SEQ, SET = 1, 2, 3, 4, 6, 13, 0x17, 0x18, 0x30, 0x31


class DerError(ValueError):
    pass


def tlv(tag, *parts):
    body = b"".join(parts)
    n = len(body)
    if n < 128:
        return bytes((tag, n)) + body
    size = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return bytes((tag, 0x80 | len(size))) + size + body


def seq(*parts):
    return tlv(SEQ, *parts)


def integer(n):
    return tlv(INT, n.to_bytes(n.bit_length() // 8 + 1, "big"))


def _base128(n):
    out = [n & 0x7F]
    while n := n >> 7:
        out.append(0x80 | n & 0x7F)
    return bytes(reversed(out))


def oid(text):
    a, b, *rest = map(int, text.split("."))
    return tlv(OID, *map(_base128, (40 * a + b, *rest)))


def anchor(text):
    """A trust anchor ID such as 32473.10 in its binary form: the contents of a RELATIVE-OID."""
    raw = b"".join(_base128(int(part)) for part in text.split("."))
    if not 1 <= len(raw) <= 32:
        raise ValueError("a trust anchor ID has 1 to 32 bytes")
    return raw


def anchor_text(raw):
    """The reverse of anchor(). Refuses padding and an unfinished last number."""
    if not 1 <= len(raw) <= 32 or raw[-1] & 0x80:
        raise DerError("not a trust anchor ID")
    out, n, fresh = [], 0, True
    for byte in raw:
        if fresh and byte == 0x80:
            raise DerError("a padded number in a trust anchor ID")
        n, fresh = n << 7 | byte & 0x7F, not byte & 0x80
        if fresh:
            out.append(str(n))
            n = 0
    return ".".join(out)


def when(seconds):
    """RFC 5280 section 4.1.2.5: UTCTime until 2049, GeneralizedTime from 2050."""
    t = time.gmtime(seconds)
    return tlv(UTC, time.strftime("%y%m%d%H%M%SZ", t).encode()) if t.tm_year < 2050 else tlv(GENERALIZED, time.strftime("%Y%m%d%H%M%SZ", t).encode())


class Reader:
    """Walks through DER and refuses anything that isn't the one shortest encoding."""

    def __init__(self, data):
        self.data, self.at = bytes(data), 0

    def peek(self):
        return self.data[self.at] if self.at < len(self.data) else None

    def _next(self, tag):
        d, at = self.data, self.at
        if at + 2 > len(d) or d[at] != tag:
            raise DerError(f"expected tag {tag:#04x} at byte {at}")
        n, at = d[at + 1], at + 2
        if n >= 0x80:
            k = n & 0x7F
            if not 1 <= k <= 4 or at + k > len(d):
                raise DerError("a length in a form that DER does not allow")
            n = int.from_bytes(d[at:at + k], "big")
            if n < 0x80 or d[at] == 0:
                raise DerError("a length that is longer than it needs to be")
            at += k
        if at + n > len(d):
            raise DerError("an element that runs past the end")
        start, self.at = self.at, at + n
        return start, at

    def whole(self, tag):
        """The next element with its tag and length."""
        start, _ = self._next(tag)
        return self.data[start:self.at]

    def body(self, tag):
        """Only the contents of the next element."""
        _, start = self._next(tag)
        return self.data[start:self.at]

    def rest(self):
        out, self.at = self.data[self.at:], len(self.data)
        return out

    def end(self):
        if self.at != len(self.data):
            raise DerError("extra bytes at the end")

    def integer(self):
        raw = self.body(INT)
        if not raw or len(raw) > 1 and (raw[0] == 0 and raw[1] < 0x80 or raw[0] == 0xFF and raw[1] >= 0x80):
            raise DerError("a badly encoded number")
        return int.from_bytes(raw, "big", signed=True)

    def time(self):
        tag = self.peek()
        text = self.body(GENERALIZED if tag == GENERALIZED else UTC).decode("ascii", "replace")
        digits = text[:-1]
        if len(text) != (15 if tag == GENERALIZED else 13) or text[-1] != "Z" or not (digits.isascii() and digits.isdigit()):
            raise DerError("a badly encoded time")
        if tag == UTC:
            digits = ("20" if digits < "50" else "19") + digits
        elif digits < "2050":
            raise DerError("this year needs the short form")
        try:
            return calendar.timegm(time.strptime(digits, "%Y%m%d%H%M%S"))
        except ValueError:
            raise DerError("not a real date") from None
