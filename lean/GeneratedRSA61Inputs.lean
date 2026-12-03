import PrattGenerated61P
import PrattGenerated61Q
import ConcreteDuplicateRSA61Inputs

set_option autoImplicit false

/-! Candidate factors are represented by their smooth predecessors. These
values are witnesses for a bounded search, not hardcoded search outputs. -/
namespace Cryptopals.GeneratedRSA61Inputs

def pFactors : List Nat :=
  [2, 57037, 57047, 57073, 57089, 57107, 57131, 57163, 57917]

def qFactors : List Nat :=
  [2, 57041, 57059, 57077, 57097, 57119, 57139, 57149, 58189]

def p : Nat := pFactors.prod + 1
def q : Nat := qFactors.prod + 1

theorem p_value : p = 229026038579354758924179800019498449963 := by decide
theorem q_value : q = 230238777630231844900352157657579745223 := by decide

theorem p_prime : p.Prime := by
  rw [p_value]
  exact PrattGenerated61P.prime

theorem q_prime : q.Prime := by
  rw [q_value]
  exact PrattGenerated61Q.prime

theorem widths : 2 ^ 127 <= p ∧ p < 2 ^ 128 ∧
    2 ^ 127 <= q ∧ q < 2 ^ 128 := by decide

theorem distinct : p ≠ q := by decide

theorem period_gcd : Nat.gcd (p - 1) (q - 1) = 2 := by decide +kernel

end Cryptopals.GeneratedRSA61Inputs
