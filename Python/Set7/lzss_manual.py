"""A compact byte-oriented LZSS compressor for the manual CRIME oracle.

Each token is two bytes: 00 xx for a literal, or length distance for
a match of 3..255 bytes in the previous 255-byte window. Matches may
overlap their own output, as in ordinary LZ77.
"""


def compress(data: bytes) -> bytes:
    output = bytearray()
    positions: dict[bytes, list[int]] = {}
    index = 0
    while index < len(data):
        key = data[index : index + 3]
        best_length = 0
        best_distance = 0
        if len(key) == 3:
            for start in positions.get(key, ()):  # oldest tie wins
                distance = index - start
                if distance > 255:
                    continue
                length = 3
                limit = min(255, len(data) - index)
                while length < limit and data[start + length] == data[index + length]:
                    length += 1
                if length > best_length:
                    best_length, best_distance = length, distance
        count = best_length if best_length >= 3 else 1
        if best_length >= 3:
            output.extend((best_length, best_distance))
        else:
            output.extend((0, data[index]))
        for position in range(index, index + count):
            if position + 3 <= len(data):
                positions.setdefault(data[position : position + 3], []).append(position)
        index += count
    return bytes(output)


def decompress(encoded: bytes) -> bytes:
    if len(encoded) % 2:
        raise ValueError("LZSS token stream must have even length")
    output = bytearray()
    for index in range(0, len(encoded), 2):
        length, value = encoded[index], encoded[index + 1]
        if length == 0:
            output.append(value)
        elif length >= 3 and 1 <= value <= len(output):
            for _ in range(length):
                output.append(output[-value])
        else:
            raise ValueError("Invalid LZSS match token")
    return bytes(output)
