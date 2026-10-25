import P256MixedProgram
import P256MixedOutputProgram
import P256DoublePrefixes

set_option autoImplicit false

/-! Exact expanded work of the deterministic mixed-add value program.
Input pointer/ABI setup is outside this arithmetic-only count. -/
namespace Cryptopals.P256MixedWork

theorem expanded_counts :
    (P256MixedProgram.program.map P256DoublePrefixes.arithmeticCost).sum = 1738 ∧
      (P256MixedProgram.program.map P256DoublePrefixes.transferCost).sum = 120 ∧
      P256MixedOutputProgram.program.length = 75 ∧
      28 + 8 + (P256MixedProgram.program.map P256DoublePrefixes.arithmeticCost).sum +
        (P256MixedProgram.program.map P256DoublePrefixes.transferCost).sum +
        P256MixedOutputProgram.program.length = 1969 := by decide

end Cryptopals.P256MixedWork
