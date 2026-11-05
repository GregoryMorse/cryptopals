import SEAAtkinDegreeFixedWork
import SEAAtkinDegreeCacheWork

set_option autoImplicit false
set_option Elab.async false

/-! The reached post-squarefreeness prefix: initialize the actual quotient
and Frobenius seed once, then perform the separate first fixed-root gcd.
That gcd leaves the retained powers/reciprocal untouched. -/
namespace Cryptopals.SEAAtkinDegreePreludeWork

open SchoofIntBridge SchoofCanonicalCoefficients SchoofSignedProductWork
open SEAAtkinDegreeInput SEAAtkinFrobeniusSeedWork SEAAtkinDegreePrices

structure Report where
  state : Runtime
  passed : Bool
  cost : Nat

def setupCost (ell count : Nat) : Nat := 2*count+SchoofSchoolbookWork.charge ell 1+11
def setupBudget (ell count : Nat) : Nat := 2*count+natUnit (ell+1)+11

noncomputable def compute (host : Bool) (p ell : Nat) [Fact (Nat.Prime p)] (input : SEAAtkinDegreeInput.Input p)
    (level : 1≤ell) (shape : Shape p ell input) : Report :=
  let seed := SEAAtkinFrobeniusSeedWork.compute host p (quotient p ell input level shape)
  let fixed := SEAAtkinDegreeFixedWork.compute host p ell input shape seed.state.powers[0]!
  ⟨seed.state,fixed.passed,seed.cost+fixed.cost+setupCost ell input.cells.length+6⟩

def budget (host : Bool) (p ell count : Nat) : Nat := SEAAtkinFrobeniusSeedWork.budget host p (ell+1)+
  SEAAtkinDegreeFixedWork.budget p ell+setupBudget ell count+6

attribute [local irreducible] SEAAtkinFrobeniusSeedWork.compute SEAAtkinFrobeniusSeedWork.budget
attribute [local irreducible] SEAAtkinDegreeFixedWork.compute SEAAtkinDegreeFixedWork.budget

theorem seed_bounded (host : Bool) (p ell : Nat) [Fact (Nat.Prime p)] (input : SEAAtkinDegreeInput.Input p)
    (level : 1≤ell) (shape : Shape p ell input) :
    BoundedRuntime p (ell+1) (compute host p ell input level shape).state := by
  have actual := SEAAtkinFrobeniusSeedWork.bounded host p (quotient p ell input level shape)
  rw [quotient_length] at actual
  exact actual

theorem seed_length (host : Bool) (p ell : Nat) [Fact (Nat.Prime p)] (input : SEAAtkinDegreeInput.Input p)
    (level : 1≤ell) (shape : Shape p ell input) : (compute host p ell input level shape).state.powers.length=1 :=
  SEAAtkinFrobeniusSeedWork.length_exact host p _

theorem power_bounded (host : Bool) (p ell : Nat) [Fact (Nat.Prime p)] (input : SEAAtkinDegreeInput.Input p)
    (level : 1≤ell) (shape : Shape p ell input) :
    Bounded p.size (ell+1) (compute host p ell input level shape).state.powers[0]! :=
  SEAAtkinFrobeniusStepWork.index_bound p (ell+1) _ (seed_bounded host p ell input level shape) 0
    (by rw [seed_length]; omega)

theorem power_normalized (host : Bool) (p ell : Nat) [Fact (Nat.Prime p)] (input : SEAAtkinDegreeInput.Input p)
    (level : 1≤ell) (shape : Shape p ell input) :
    normalizeFieldArray p (compute host p ell input level shape).state.powers[0]! =
      (compute host p ell input level shape).state.powers[0]! := by
  have within : 0<(compute host p ell input level shape).state.powers.length := by rw [seed_length]; omega
  have member := List.getElem_mem within
  have normalized := SEAAtkinFrobeniusSeedWork.power_normalized host p (quotient p ell input level shape) _ member
  simpa only [List.getElem!_eq_getElem?_getD,List.getElem?_eq_getElem within,Option.getD_some] using normalized

theorem power_canonical (host : Bool) (p ell : Nat) [Fact (Nat.Prime p)] (input : SEAAtkinDegreeInput.Input p)
    (level : 1≤ell) (shape : Shape p ell input) :
    Canonical p (compute host p ell input level shape).state.powers[0]! :=
  SchoofPolynomialArrayBounds.canonical_cells p (Fact.out : Nat.Prime p).pos _ (power_normalized host p ell input level shape)

theorem setup_cost (ell count : Nat) : setupCost ell count≤setupBudget ell count := by
  have charge : SchoofSchoolbookWork.charge ell (1 : Int)≤natUnit (ell+1) := nat_charge (ell+1) ell 1 (by omega) (by omega)
  unfold setupCost setupBudget
  omega

theorem complete_cost (host : Bool) (p ell : Nat) [Fact (Nat.Prime p)] (input : SEAAtkinDegreeInput.Input p)
    (level : 1≤ell) (shape : Shape p ell input) :
    (compute host p ell input level shape).cost≤budget host p ell input.cells.length := by
  have seeded := SEAAtkinFrobeniusSeedWork.complete_cost host p (quotient p ell input level shape)
  rw [quotient_length] at seeded
  have fixed := SEAAtkinDegreeFixedWork.complete_cost host p ell input shape
    (compute host p ell input level shape).state.powers[0]! level (power_canonical host p ell input level shape)
    (power_bounded host p ell input level shape).1
  have setup := setup_cost ell input.cells.length
  change (SEAAtkinFrobeniusSeedWork.compute host p (quotient p ell input level shape)).cost+
    (SEAAtkinDegreeFixedWork.compute host p ell input shape (compute host p ell input level shape).state.powers[0]!).cost+
      setupCost ell input.cells.length+6≤_
  unfold budget
  omega

end Cryptopals.SEAAtkinDegreePreludeWork
