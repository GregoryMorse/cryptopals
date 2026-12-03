import PrattGenerated61P
import PrattGenerated61Q
import ConcreteDuplicateRSA61Inputs

set_option autoImplicit false

/-! Candidate factors are represented by their smooth predecessors. These
values are witnesses for a bounded search, not hardcoded search outputs. -/
namespace Cryptopals.GeneratedRSA61Inputs

def pFactors : List Nat :=
  [2, 57503, 57527, 57529, 57557, 57559, 57571, 57727, 58129]

def qFactors : List Nat :=
  [2, 59009, 59011, 59021, 59023, 59029, 59051, 59077, 59791]

def p : Nat := pFactors.prod + 1
def q : Nat := qFactors.prod + 1

theorem p_value : p = 243593700436314810410174544267958976783 := by decide
theorem q_value : q = 298714291371095581201817230934883732203 := by decide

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
