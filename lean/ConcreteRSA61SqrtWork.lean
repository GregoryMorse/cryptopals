import ConcreteRSA61PrimeGuardWork
import ManualSquareRootBitWork

set_option autoImplicit false
set_option Elab.async false

/-! The manual branch of each pinned RSA solve calls the same Newton floor
square root once for every factor in the two replacement-prime tables.
Both Python and C# start Newton iteration at the input factor. The normal
branch uses a host square-root implementation and is not included in this
manual-source work charge. -/
namespace Cryptopals.ConcreteRSA61SqrtWork

open ConcreteRSA61PrimeGuardWork
open ManualSquareRootBitWork

def allRootCost : Nat :=
  (allFactors.map fun factor => entryCost factor factor).sum

theorem manual_root_outputs :
    ∀ factor ∈ allFactors,
      (ManualIntegerSquareRoot.manual factor).1 = factor.sqrt := by
  intro factor _
  exact ManualIntegerSquareRoot.manual_exact factor

theorem list_root_cost_le (factors : List Nat)
    (bounded : ∀ factor ∈ factors, factor < 2 ^ 18) :
    (factors.map fun factor => entryCost factor factor).sum ≤
      factors.length * entryBudget 18 := by
  induction factors with
  | nil => simp
  | cons factor rest ih =>
      have headBound := bounded factor (by simp)
      have tailBound : ∀ value ∈ rest, value < 2 ^ 18 := by
        intro value member
        exact bounded value (by simp [member])
      have tail := ih tailBound
      have head := manual_entry_cost factor 18 (by decide)
        (Nat.size_le.mpr headBound)
      simp only [List.map_cons, List.sum_cons, List.length_cons,
        Nat.add_mul, Nat.one_mul]
      omega

theorem concrete_root_budget : entryBudget 18 = 122364 := by decide

theorem one_manual_solve_root_cost_le : allRootCost ≤ 2324916 := by
  have counts := ConcreteRSA61PrimeGuardWork.exact_guard_counts
  have bound := list_root_cost_le allFactors counts.2.2.2
  change allRootCost ≤ allFactors.length * entryBudget 18 at bound
  rw [counts.1, concrete_root_budget] at bound
  exact bound

theorem both_manual_solve_root_cost_le : 2 * allRootCost ≤ 4649832 := by
  have one := one_manual_solve_root_cost_le
  omega

end Cryptopals.ConcreteRSA61SqrtWork
