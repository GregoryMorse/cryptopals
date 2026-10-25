import P256TableArray
import P256DoublePrefixes
import P256AddWork

set_option autoImplicit false

/-! Exact source call counts and expanded primitive work. Array copying
is charged as twelve element copies, without inventing a native memcpy ABI. -/
namespace Cryptopals.P256TableWork

open P256TableMachine

def doubles : Instruction → Nat | .double _ _ => 1 | _ => 0
def additions : Instruction → Nat | .add _ _ _ => 1 | _ => 0
def copies : Instruction → Nat | .store _ _ => 12 | _ => 0

theorem exact_counts :
    (P256TableProgram.program.map doubles).sum = 8 ∧
      (P256TableProgram.program.map additions).sum = 7 ∧
      (P256TableProgram.program.map copies).sum = 192 ∧
      8 * (1310 + 116) + 7 * (2481 + 196) = 30147 := by decide

theorem table_shape : 16 * 3 * 4 = 192 ∧ 31 = 8 + 7 + 16 := by decide

end Cryptopals.P256TableWork
