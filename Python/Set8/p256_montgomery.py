"""Literal historical field-word programs and their arithmetic reference.

The JSON schedules are transcribed from the pinned Go 1.8.1 source. This
interpreter models word arithmetic only; pointers, calling conventions and
machine execution are outside its domain. No cryptographic library is used.
"""

import json
from dataclasses import dataclass
from functools import cache
from pathlib import Path

WORD_BITS = 64
RADIX = 1 << WORD_BITS
MASK = RADIX - 1
LIMB_MODULUS = 1 << 256
PRIME = LIMB_MODULUS - (1 << 224) + (1 << 192) + (1 << 96) - 1


@cache
def programs() -> dict:
    path = (
        Path(__file__).resolve().parents[2] / "data/research/go181/word-programs.json"
    )
    return json.loads(path.read_text(encoding="utf-8"))["programs"]


@dataclass(frozen=True)
class Execution:
    result: int
    carry: bool
    instructions: int
    multiplications: int
    registers: tuple[tuple[str, int], ...]
    trace: tuple[tuple[int, bool, tuple[tuple[str, int], ...]], ...]


def execute(name: str, left: int, right: int = 0, *, record: bool = False) -> Execution:
    """Execute the exact word schedule on arbitrary bounded raw operands."""
    return execute_program(programs()[name], left, right, record=record)


def execute_program(
    program: dict, left: int, right: int = 0, *, sign: int = 0, record: bool = False
) -> Execution:
    """Execute an explicit transcribed word program with fixed input/output banks."""
    if not 0 <= left < LIMB_MODULUS or not 0 <= right < LIMB_MODULUS:
        raise ValueError("operands must fit four unsigned words")
    if not 0 <= sign < RADIX:
        raise ValueError("sign condition must fit an unsigned word")
    memory = dict(
        left=[left >> (WORD_BITS * i) & MASK for i in range(4)],
        right=[right >> (WORD_BITS * i) & MASK for i in range(4)],
        output=[0] * 4,
        sign=[sign],
    )
    registers = {
        register: memory[which][index]
        for register, (which, index) in program["initialWords"].items()
    }
    carry = False
    zero: bool | None = None
    trace = []

    def read(operand):
        kind, *value = operand
        if kind == "register":
            return registers[value[0]]
        if kind == "immediate":
            return int(value[0]) % RADIX
        return memory[value[0]][value[1]]

    def write(operand, value):
        assert 0 <= value < RADIX
        if operand[0] == "register":
            registers[operand[1]] = value
        else:
            assert operand[0] == "memory" and operand[1] == "output"
            memory["output"][operand[2]] = value

    for instruction in program["instructions"]:
        op, operands = instruction["op"], instruction["args"]
        if op == "MULQ":
            product = registers["AX"] * read(operands[0])
            registers["AX"], registers["DX"] = product % RADIX, product // RADIX
            carry = registers["DX"] != 0
            zero = None  # MUL leaves this flag undefined.
        else:
            source, destination = operands
            if op == "XORQ" and source == destination:
                write(destination, 0)
                carry = False
                zero = True
            elif op in ("MOVQ", "CMOVQCS", "CMOVQEQ", "CMOVQNE"):
                if op in ("CMOVQEQ", "CMOVQNE") and zero is None:
                    raise ValueError("conditional move reads an undefined zero flag")
                selected = (
                    op == "MOVQ"
                    or op == "CMOVQCS"
                    and carry
                    or op == "CMOVQEQ"
                    and zero
                    or op == "CMOVQNE"
                    and not zero
                )
                if selected:
                    write(destination, read(source))
            else:
                value, old = read(source), read(destination)
                if op in ("ADDQ", "ADCQ"):
                    total = old + value + (int(carry) if op == "ADCQ" else 0)
                    write(destination, total % RADIX)
                    carry = total >= RADIX
                    zero = total % RADIX == 0
                elif op in ("SUBQ", "SBBQ"):
                    total = old - value - (int(carry) if op == "SBBQ" else 0)
                    write(destination, total % RADIX)
                    carry = total < 0
                    zero = total % RADIX == 0
                elif op == "XORQ":
                    write(destination, old ^ value)
                    carry = False
                    zero = old ^ value == 0
                elif op == "TESTQ":
                    carry, zero = False, old & value == 0
                elif op == "ANDQ":
                    write(destination, old & value)
                    carry, zero = False, old & value == 0
                elif op == "SHRDQ":
                    # The source uses only SHRQ $1, low:high (Plan 9 syntax).
                    result = old // 2 + (value % 2) * (RADIX // 2)
                    write(destination, result)
                    carry, zero = bool(old % 2), result == 0
                elif op == "SHLQ":
                    assert 0 < value < WORD_BITS
                    write(destination, old << value & MASK)
                    carry = bool(old >> (WORD_BITS - value) & 1)
                    zero = old << value & MASK == 0
                elif op == "SHRQ":
                    assert 0 < value < WORD_BITS
                    write(destination, old >> value)
                    carry = bool(old >> (value - 1) & 1)
                    zero = old >> value == 0
                else:
                    raise ValueError(f"unknown opcode: {op}")
        if record:
            trace.append(
                (instruction["sourceLine"], carry, tuple(sorted(registers.items())))
            )
    words = (
        [registers[register] for register in program["outputRegisters"]]
        if program["outputRegisters"]
        else memory["output"]
    )
    result = sum(word << (WORD_BITS * index) for index, word in enumerate(words))
    return Execution(
        result,
        carry,
        program["instructionCount"],
        program["multiplications"],
        tuple(sorted(registers.items())),
        tuple(trace),
    )


def reduction_reference(value: int) -> tuple[int, int]:
    """Four unwrapped REDC steps and the source's single final subtraction.

    The second result is the full value before that subtraction. A raw
    source result may be noncanonical; no extra reduction is silently added.
    """
    if not 0 <= value < LIMB_MODULUS * LIMB_MODULUS:
        raise ValueError("input must fit eight unsigned words")
    current = value
    for _ in range(4):
        low = current % RADIX
        current = (current + low * PRIME) // RADIX
    reduced = current - PRIME if current >= PRIME else current
    return reduced % LIMB_MODULUS, current


def multiply(left: int, right: int) -> int:
    return execute("p256MulInternal", left, right).result


def square(value: int) -> int:
    return execute("p256SqrInternal", value).result


def decode(value: int) -> int:
    return execute("p256FromMont", value).result
