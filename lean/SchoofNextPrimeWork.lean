import SchoofNextPrimeMeaning

set_option autoImplicit false
set_option Elab.async false

/-! Complete all-outcome candidate-loop cost in original inputs. Every
failed manual primality call is charged, including the terminal guard.
Monotone prices support the later one-time characteristic skip. -/
namespace Cryptopals.SchoofNextPrimeWork

open SchoofNextPrimeProgram EuclideanWorkBound

def trialPrice (upper : Nat) : Nat := SchoofTrialPrimeWork.budget (upper : Int)
def stepBudget (upper : Nat) : Nat :=
  trialPrice upper+(2*upper.size+3)^2+(upper.size+3)^2+10
def budget (csharp : Bool) (previous : Int) : Nat :=
  rawGuardCost previous+doublingCost previous.toNat+setupCost csharp previous.toNat+
    (previous.toNat+1)*stepBudget (2*previous.toNat)+3

theorem trial_unit_mono (before after : Nat) (within : before ≤ after) :
    SchoofTrialPrimeWork.unitBudget before ≤ SchoofTrialPrimeWork.unitBudget after := by
  unfold SchoofTrialPrimeWork.unitBudget SchoofTrialPrimeWork.guardBudget
    SchoofTrialPrimeWork.remainderBudget SchoofTrialPrimeWork.incrementBudget
  gcongr

theorem trial_budget_mono (before after : Nat) (within : before ≤ after) : trialPrice before ≤ trialPrice after := by
  have bits := Nat.size_le_size within
  have roots := Nat.sqrt_le_sqrt within
  have units := trial_unit_mono before.size after.size bits
  have product := Nat.mul_le_mul (show before.sqrt+2 ≤ after.sqrt+2 by omega) units
  have guard : SchoofTrialPrimeProgram.rawGuardCost (before : Int) ≤ SchoofTrialPrimeProgram.rawGuardCost (after : Int) := by
    simp only [SchoofTrialPrimeProgram.rawGuardCost, Int.natAbs_natCast]
    gcongr
  dsimp only [trialPrice, SchoofTrialPrimeWork.budget, Int.toNat_natCast]
  omega

theorem trial_complete_cost (csharp : Bool) (upper current : Nat) (within : current ≤ upper) :
    (SchoofTrialPrimeProgram.compute csharp (current : Int)).work ≤ trialPrice upper :=
  (SchoofTrialPrimeWork.complete_cost csharp current).trans (trial_budget_mono current upper within)

theorem guard_complete_cost (upper current : Nat) (within : current ≤ upper+1) :
    testCost upper current ≤ (2*upper.size+3)^2+2 := by
  have fee := SchoofTrialPrimeWork.fee_bound current upper (upper.size+1) (upper.size+1)
    (SchoofTrialPrimeWork.cursor_bits upper current within) (by omega)
  have same : upper.size+1+(upper.size+1)+1 = 2*upper.size+3 := by omega
  rw [same] at fee
  unfold testCost
  omega

theorem increment_complete_cost (upper current : Nat) (within : current ≤ upper+1) :
    incrementCost current ≤ (upper.size+3)^2+2 := by
  have fee := SchoofTrialPrimeWork.fee_bound current 1 (upper.size+1) 1
    (SchoofTrialPrimeWork.cursor_bits upper current within) (by decide)
  have same : upper.size+1+1+1 = upper.size+3 := by omega
  rw [same] at fee
  unfold incrementCost
  omega

attribute [local irreducible] trialPrice

theorem scan_complete_cost (csharp : Bool) (upper current : Nat) (within : current ≤ upper+1) :
    (scan csharp upper current).work ≤ (upper+2-current)*stepBudget upper := by
  have guard := guard_complete_cost upper current within
  have increment := increment_complete_cost upper current within
  rw [scan]
  dsimp only
  split
  · rename_i running
    have trial := trial_complete_cost csharp upper current running
    have potential : upper+2-current = (upper+2-(current+1))+1 := by omega
    rw [potential, Nat.add_mul, Nat.one_mul]
    split
    · dsimp only [stepBudget]
      omega
    · have later := scan_complete_cost csharp upper (current+1) (by omega)
      dsimp only [stepBudget] at later ⊢
      omega
  · rename_i stopped
    have potential : upper+2-current = 1 := by omega
    rw [potential, Nat.one_mul]
    dsimp only [stepBudget]
    omega
termination_by upper+1-current
decreasing_by omega

theorem complete_cost (csharp : Bool) (previous : Int) : (compute csharp previous).work ≤ budget csharp previous := by
  have scanned := scan_complete_cost csharp (2*previous.toNat) (previous.toNat+1) (by omega)
  have potential : 2*previous.toNat+2-(previous.toNat+1) = previous.toNat+1 := by omega
  rw [potential] at scanned
  unfold compute
  dsimp only
  split
  · dsimp only [budget]
    omega
  · split <;> dsimp only [budget] <;> omega

theorem step_budget_mono (before after : Nat) (within : before ≤ after) : stepBudget before ≤ stepBudget after := by
  have trial := trial_budget_mono before after within
  have bits := Nat.size_le_size within
  have first : (2*before.size+3)^2 ≤ (2*after.size+3)^2 := by gcongr
  have second : (before.size+3)^2 ≤ (after.size+3)^2 := by gcongr
  unfold stepBudget
  omega

theorem budget_mono (csharp : Bool) (before after : Nat) (within : before ≤ after) :
    budget csharp (before : Int) ≤ budget csharp (after : Int) := by
  have bits := Nat.size_le_size within
  have doubledBits := Nat.size_le_size (show 2*before ≤ 2*after by omega)
  have steps := step_budget_mono (2*before) (2*after) (by omega)
  have product := Nat.mul_le_mul (show before+1 ≤ after+1 by omega) steps
  have raw : rawGuardCost (before : Int) ≤ rawGuardCost (after : Int) := by
    simp only [rawGuardCost, Int.natAbs_natCast]
    gcongr
  have doubled : doublingCost before ≤ doublingCost after := by
    unfold doublingCost divisionCharge
    gcongr
  have setup : setupCost csharp before ≤ setupCost csharp after := by
    cases csharp <;> simp only [setupCost, Bool.false_eq_true, ite_false, ite_true]
    · unfold divisionCharge
      gcongr
    · unfold divisionCharge
      gcongr
  dsimp only [budget, Int.toNat_natCast]
  omega

end Cryptopals.SchoofNextPrimeWork
