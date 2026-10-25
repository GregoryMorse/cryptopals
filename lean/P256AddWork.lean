import P256AddProgram
import P256DoublePrefixes

set_option autoImplicit false

/-! Exact arithmetic and value-transfer counts for the complete full-add
body. These exclude pointer-only ABI administration and CALL/RET mechanics. -/
namespace Cryptopals.P256AddWork

theorem expanded_instruction_counts :
    (P256AddProgram.program.map P256DoublePrefixes.arithmeticCost).sum = 2481 ∧
      (P256AddProgram.program.map P256DoublePrefixes.transferCost).sum = 172 ∧
      P256AddProgram.vectorProgram.length * 2 = 24 ∧
      (P256AddProgram.program.map (fun op => P256DoublePrefixes.arithmeticCost op + P256DoublePrefixes.transferCost op)).sum +
        P256AddProgram.vectorProgram.length * 2 = 2677 := by decide

end Cryptopals.P256AddWork
