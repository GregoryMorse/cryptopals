"""Exact raw P-256 point arithmetic and historical sixteen-point table.

The default multiplication uses a manual four-by-four word product.
The efficient reference route keeps Python's integer product. Both retain
the historical noncanonical representation, without implicit normalization.
"""

WORD_BITS = 64
RADIX = 1 << WORD_BITS
WORD_MASK = RADIX - 1
MODULUS = 1 << 256
PRIME = MODULUS - (1 << 224) + (1 << 192) + (1 << 96) - 1
GAP = MODULUS - PRIME
RawPoint = tuple[int, int, int]


def _check(point: RawPoint) -> None:
    if len(point) != 3 or any(not 0 <= value < MODULUS for value in point):
        raise ValueError("a raw point must contain three unsigned 256-bit values")


def multiply(left: int, right: int, *, manual: bool = True) -> int:
    """Exact historical Montgomery product, including its final word wrap."""
    if not 0 <= left < MODULUS or not 0 <= right < MODULUS:
        raise ValueError("multiplication inputs must fit four unsigned words")
    if manual:
        product = [0] * 8
        for row in range(4):
            carry = 0
            a = left >> (WORD_BITS * row) & WORD_MASK
            for column in range(4):
                b = right >> (WORD_BITS * column) & WORD_MASK
                total = product[row + column] + a * b + carry
                product[row + column] = total & WORD_MASK
                carry = total >> WORD_BITS
            product[row + 4] = carry
        value = 0
        for limb in reversed(product):
            value = (value << WORD_BITS) + limb
    else:
        value = left * right
    for _ in range(4):
        value = (value + (value & WORD_MASK) * PRIME) >> WORD_BITS
    return (value - PRIME if value >= PRIME else value) & (MODULUS - 1)


def _add(left: int, right: int) -> int:
    total = left + right
    return total if total < PRIME else (total - PRIME) & (MODULUS - 1)


def _subtract(left: int, right: int) -> int:
    if right <= left:
        difference = left - right
        return difference + PRIME if difference < GAP else difference
    return left + PRIME - right if right <= left + PRIME else MODULUS + left - right


def double(point: RawPoint, *, manual: bool = True) -> RawPoint:
    """The complete nineteen-node raw doubling computation."""
    _check(point)

    def m(a: int, b: int) -> int:
        return multiply(a, b, manual=manual)

    x, y, z = point
    z2 = m(z, z)
    mplus = _add(z2, x)
    zy = m(z, y)
    zout = _add(zy, zy)
    mminus = _subtract(x, z2)
    m0 = m(mminus, mplus)
    m2 = _add(m0, m0)
    slope = _add(m0, m2)
    y2 = _add(y, y)
    s0 = m(y2, y2)
    yfour = m(s0, s0)
    yhalf = (yfour + (PRIME if yfour & 1 else 0)) >> 1
    s = m(x, s0)
    s2 = _add(s, s)
    msq = m(slope, slope)
    xout = _subtract(msq, s2)
    delta = _subtract(s, xout)
    ytmp = m(delta, slope)
    return xout, _subtract(ytmp, yhalf), zout


def add(left: RawPoint, right: RawPoint, *, manual: bool = True) -> RawPoint:
    """The complete raw distinct-point formula, retaining its actual exceptions."""
    _check(left)
    _check(right)

    def m(a: int, b: int) -> int:
        return multiply(a, b, manual=manual)

    x1, y1, z1 = left
    x2, y2, z2 = right
    z2sqr = m(z2, z2)
    z2cub = m(z2sqr, z2)
    s1 = m(z2cub, y1)
    z1sqr = m(z1, z1)
    z1cub = m(z1sqr, z1)
    s2 = m(z1cub, y2)
    r = _subtract(s2, s1)
    u1, u2 = m(z2sqr, x1), m(z1sqr, x2)
    h = _subtract(u2, u1)
    rsqr, hsqr = m(r, r), m(h, h)
    hcub = m(hsqr, h)
    s1hcub = m(hcub, s1)
    z12 = m(z1, z2)
    zout = m(z12, h)
    v = m(hsqr, u1)
    v2 = _add(v, v)
    xpartial = _subtract(rsqr, v2)
    xout = _subtract(xpartial, hcub)
    delta = _subtract(v, xout)
    rtmp = m(delta, r)
    return xout, _subtract(rtmp, s1hcub), zout


def store_point(memory: list[int], slot: int, point: RawPoint) -> None:
    """Copy all twelve little-endian words to the exact source offset."""
    _check(point)
    if len(memory) != 192 or not 0 <= slot < 16:
        raise ValueError("a table has sixteen twelve-word entries")
    for coordinate, value in enumerate(point):
        for limb in range(4):
            memory[12 * slot + 4 * coordinate + limb] = (
                value >> (WORD_BITS * limb) & WORD_MASK
            )


def read_point(memory: list[int], slot: int) -> RawPoint:
    if len(memory) != 192 or not 0 <= slot < 16:
        raise ValueError("a table has sixteen twelve-word entries")
    coordinates = []
    for coordinate in range(3):
        value = 0
        for limb in range(3, -1, -1):
            value = (value << WORD_BITS) + memory[12 * slot + 4 * coordinate + limb]
        coordinates.append(value)
    return coordinates[0], coordinates[1], coordinates[2]


def build_words(point: RawPoint, *, manual: bool = True) -> list[int]:
    """Run the actual temporary-update and store order from Go 1.8.1."""
    _check(point)
    memory = [0] * 192

    def d(p: RawPoint) -> RawPoint:
        return double(p, manual=manual)

    def a(p: RawPoint, q: RawPoint) -> RawPoint:
        return add(p, q, manual=manual)

    def store(slot: int, p: RawPoint) -> None:
        store_point(memory, slot, p)

    store(0, point)
    t0 = d(point)
    t1 = d(t0)
    t2 = d(t1)
    t3 = d(t2)
    store(1, t0)
    store(3, t1)
    store(7, t2)
    store(15, t3)
    t0, t1, t2 = a(t0, point), a(t1, point), a(t2, point)
    store(2, t0)
    store(4, t1)
    store(8, t2)
    t0, t1 = d(t0), d(t1)
    store(5, t0)
    store(9, t1)
    t2, t1 = a(t0, point), a(t1, point)
    store(6, t2)
    store(10, t1)
    t0, t2 = d(t0), d(t2)
    store(11, t0)
    store(13, t2)
    t0, t2 = a(t0, point), a(t2, point)
    store(12, t0)
    store(14, t2)
    return memory


def build(point: RawPoint, *, manual: bool = True) -> tuple[RawPoint, ...]:
    memory = build_words(point, manual=manual)
    return tuple(read_point(memory, slot) for slot in range(16))
