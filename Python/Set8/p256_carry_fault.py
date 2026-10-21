"""Arithmetic and word-level flag model of the PARIS256 P-256 carry fault.

This models the single subtraction's raw 256-bit limb output. The current
Challenge 66 attack still uses its challenge-permitted artificial fault oracle;
The aggregate flag model uses a 256-bit word operation; `assembly_limb_trace`
independently executes all four 64-bit subtraction and correction steps.
Historical binary and curve-operation refinement remain separate tasks.
"""

from dataclasses import dataclass

REGISTER_MODULUS = 1 << 64
LIMB_MODULUS = 1 << 256
PRIME = LIMB_MODULUS - (1 << 224) + (1 << 192) + (1 << 96) - 1
CARRY_GAP = LIMB_MODULUS - PRIME


def _require_field_operands(a: int, b: int) -> None:
    if not 0 <= a < PRIME or not 0 <= b < PRIME:
        raise ValueError("P-256 subtraction needs canonical field operands")


def _require_limb_operands(a: int, b: int) -> None:
    if not 0 <= a < LIMB_MODULUS or not 0 <= b < LIMB_MODULUS:
        raise ValueError("P-256 subtraction needs 256-bit limb operands")


def reduced_subtract(a: int, b: int) -> int:
    """The correct canonical representative in [0, p)."""
    _require_field_operands(a, b)
    return a - b if b <= a else a + PRIME - b


def carry_fault_triggered(a: int, b: int) -> bool:
    """The paper's rare noncanonical-output interval."""
    _require_field_operands(a, b)
    return b <= a and a - b < CARRY_GAP


def vulnerable_subtract(a: int, b: int) -> int:
    """Raw limb value selected by the historical faulty conditional move."""
    correct = reduced_subtract(a, b)
    return correct + PRIME if carry_fault_triggered(a, b) else correct


def patched_subtract_raw(a: int, b: int) -> int:
    """Go 1.8.2's corrected selector on any two 256-bit limbs."""
    _require_limb_operands(a, b)
    wrapped = (a - b) % LIMB_MODULUS
    return (wrapped + PRIME) % LIMB_MODULUS if a < b else wrapped


@dataclass(frozen=True)
class SubtractionTrace:
    wrapped_difference: int
    borrow: bool
    correction_sum: int
    carry: bool
    corrected_word: int
    selector_register: int
    output: int


@dataclass(frozen=True)
class LimbSubtractionTrace:
    """The four SUBQ/SBBQ and ADDQ/ADCQ stages of the published routine."""

    difference_limbs: tuple[int, int, int, int]
    borrows: tuple[bool, bool, bool, bool]
    corrected_limbs: tuple[int, int, int, int]
    carries: tuple[bool, bool, bool, bool]
    selector_register: int
    output: int


@dataclass(frozen=True)
class InlineDoubleTrace:
    """The source `p256MulBy2Inline` 257-bit carry and reduction path."""

    wrapped_double: int
    carry: bool
    attempted_subtraction: int
    borrow: bool
    output: int


def _limbs(value: int) -> tuple[int, int, int, int]:
    mask = REGISTER_MODULUS - 1
    return tuple((value >> (64 * index)) & mask for index in range(4))


def _join_limbs(values: tuple[int, int, int, int]) -> int:
    return sum(value << (64 * index) for index, value in enumerate(values))


def assembly_inline_double(value: int) -> InlineDoubleTrace:
    """Execute the source macro's doubling, tentative subtraction and select.

    The output resides in the macro's `t0..t3` words. The input is a raw
    256-bit limb, which may be noncanonical after the vulnerable subtraction.
    """
    if not 0 <= value < LIMB_MODULUS:
        raise ValueError("inline P-256 doubling needs a 256-bit limb")
    doubled = 2 * value
    wrapped = doubled % LIMB_MODULUS
    carry = doubled >= LIMB_MODULUS
    attempted = (wrapped - PRIME) % LIMB_MODULUS
    borrow = doubled < PRIME
    return InlineDoubleTrace(
        wrapped, carry, attempted, borrow, wrapped if borrow else attempted
    )


def assembly_limb_trace_raw(a: int, b: int) -> LimbSubtractionTrace:
    """Execute the four-register chain on any 256-bit limb operands."""
    _require_limb_operands(a, b)
    mask = REGISTER_MODULUS - 1
    difference: list[int] = []
    borrows: list[bool] = []
    borrow = False
    for left, right in zip(_limbs(a), _limbs(b), strict=True):
        raw = left - right - int(borrow)
        borrow = raw < 0
        difference.append(raw & mask)
        borrows.append(borrow)

    corrected: list[int] = []
    carries: list[bool] = []
    carry = False
    for word, modulus_word in zip(difference, _limbs(PRIME), strict=True):
        raw = word + modulus_word + int(carry)
        carry = raw >= REGISTER_MODULUS
        corrected.append(raw & mask)
        carries.append(carry)

    selector = ((mask if borrow else 0) + int(carry)) & mask
    difference_words = tuple(difference)
    corrected_words = tuple(corrected)
    return LimbSubtractionTrace(
        difference_words,
        tuple(borrows),
        corrected_words,
        tuple(carries),
        selector,
        _join_limbs(corrected_words if selector == 0 else difference_words),
    )


def assembly_limb_trace(a: int, b: int) -> LimbSubtractionTrace:
    """Canonical-operand entry point for the source register chain."""
    _require_field_operands(a, b)
    return assembly_limb_trace_raw(a, b)


def assembly_trace_raw(a: int, b: int) -> SubtractionTrace:
    """Model Go 1.8.1's borrow, carry, ADCQ and CMOVQNE for raw limbs."""
    _require_limb_operands(a, b)
    wrapped_difference = (a - b) % LIMB_MODULUS
    borrow = a < b
    correction_sum = wrapped_difference + PRIME
    carry = correction_sum >= LIMB_MODULUS
    corrected_word = correction_sum % LIMB_MODULUS
    selector_register = (
        (REGISTER_MODULUS - 1 if borrow else 0) + int(carry)
    ) % REGISTER_MODULUS
    output = corrected_word if selector_register == 0 else wrapped_difference
    return SubtractionTrace(
        wrapped_difference,
        borrow,
        correction_sum,
        carry,
        corrected_word,
        selector_register,
        output,
    )


def assembly_trace(a: int, b: int) -> SubtractionTrace:
    """Canonical-operand entry point for the aggregate assembly model."""
    _require_field_operands(a, b)
    return assembly_trace_raw(a, b)
