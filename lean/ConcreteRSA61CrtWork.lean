import ConcreteRSA61PrimeGuardWork
import RSA61CrtStepWork

set_option autoImplicit false
set_option Elab.async false

/-! The two local generalized-CRT folds and the final two-residue fold
on the pinned Challenge 61 replacement primes. Each fold uses the checked
source-shaped branch cost, including the handwritten gcd and inverse core.
The host `manual` flag now reaches all three folds in both languages. -/
namespace Cryptopals.ConcreteRSA61CrtWork

open ConcreteDuplicateRSA61Inputs
open ConcreteRSA61BsgsBudget
open RSA61CrtEuclidCoreWork
open RSA61CrtStepWork

theorem factor_periods :
    (∀ factor ∈ factorsP, 0 < factor ∧ factor ∣ p - 1) ∧
    (∀ factor ∈ factorsQ, 0 < factor ∧ factor ∣ q - 1) := by
  decide +kernel

theorem left_local_cost_le (exponent : Nat) :
    (foldStep (recordsFor exponent factorsP) (0, 1)).2 ≤
      1195413858 := by
  have work := records_step_work_le exponent (p - 1) factorsP
    (by decide) (by decide) factor_periods.1
  have length : factorsP.length = 9 := by decide
  simpa only [length, show 9 * 132823762 = 1195413858 by norm_num] using work

theorem right_local_cost_le (exponent : Nat) :
    (foldStep (recordsFor exponent factorsQ) (0, 1)).2 ≤
      1328237620 := by
  have work := records_step_work_le exponent (q - 1) factorsQ
    (by decide) (by decide) factor_periods.2
  have length : factorsQ.length = 10 := by decide
  simpa only [length, show 10 * 132823762 = 1328237620 by norm_num] using work

def crossRecords : List SubgroupCrt57.Congruence :=
  [((residueP : Int), p - 1), ((residueQ : Int), q - 1)]

theorem cross_cost_le :
    (foldStep crossRecords (0, 1)).2 ≤ 265647524 := by
  change (foldStep [((residueP : Int), p - 1),
    ((residueQ : Int), q - 1)] (0, 1)).2 ≤ 265647524
  exact two_record_step_work_le _ _
    (by decide) (by decide)
    (by decide) (by decide)
    (by decide) (by decide)

def oneSolveCost (leftExponent rightExponent : Nat) : Nat :=
  (foldStep (recordsFor leftExponent factorsP) (0, 1)).2 +
  (foldStep (recordsFor rightExponent factorsQ) (0, 1)).2 +
  (foldStep crossRecords (0, 1)).2

theorem one_solve_cost_le (leftExponent rightExponent : Nat) :
    oneSolveCost leftExponent rightExponent ≤ 2789299002 := by
  have left := left_local_cost_le leftExponent
  have right := right_local_cost_le rightExponent
  have cross := cross_cost_le
  unfold oneSolveCost
  omega

theorem two_solve_cost_le :
    2 * oneSolveCost residueP residueQ ≤ 5578598004 := by
  have one := one_solve_cost_le residueP residueQ
  omega

theorem counted_cross_value :
    (runStep crossRecords).1 = SubgroupCrt57.run crossRecords :=
  run_step_value crossRecords

end Cryptopals.ConcreteRSA61CrtWork
