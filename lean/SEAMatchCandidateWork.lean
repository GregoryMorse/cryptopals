import SEAMatchRestrictionWork
import SEACrtMatchingWidths

set_option autoImplicit false
set_option Elab.async false

/-! Raw signed match arithmetic, short-circuit Hasse tests and the source
restriction assertion. The raw expression is priced before range-derived
widths are used. Restriction failure is distinct from budget deferral. -/
namespace Cryptopals.SEAMatchCandidateWork

open SEAControllerFallback SchoofCrtStepWork

noncomputable instance checksDecidable (candidate : Int) (observations : List Observation) :
    Decidable (SEAMatchRestrictionWork.Checks candidate observations) := Classical.propDecidable _

structure Parameters where
  trace : Int
  base : Nat
  leftMod : Nat
  rightMod : Nat
  bound : Nat
  observations : List Observation

def value (input : Parameters) (left right : Int) : Int :=
  input.trace + (input.base : Int) * ((input.rightMod : Int)*left + (input.leftMod : Int)*right)

def arithmeticCost (input : Parameters) (left right : Int) : Nat :=
  let l := (input.rightMod : Int)*left
  let r := (input.leftMod : Int)*right
  charge input.rightMod left + charge input.leftMod right + charge l r +
    charge input.base (l+r) + charge input.trace ((input.base : Int)*(l+r)) + 6

def operandBits (input : Parameters) (leftBits rightBits : Nat) : Nat :=
  input.trace.natAbs.size + input.base.size + input.leftMod.size + input.rightMod.size +
    input.bound.size + leftBits + rightBits + 1

theorem raw_width (input : Parameters) (left right : Int) (bits : Nat)
    (traceBits : input.trace.natAbs.size ≤ bits) (baseBits : input.base.size ≤ bits)
    (leftModBits : input.leftMod.size ≤ bits) (rightModBits : input.rightMod.size ≤ bits)
    (leftBits : left.natAbs.size ≤ bits) (rightBits : right.natAbs.size ≤ bits) :
    (value input left right).natAbs.size ≤ 3*bits+2 := by
  have l := signed_product_bits (input.rightMod : Int) left bits bits
    (by simpa only [Int.natAbs_natCast] using rightModBits) leftBits
  have r := signed_product_bits (input.leftMod : Int) right bits bits
    (by simpa only [Int.natAbs_natCast] using leftModBits) rightBits
  have sum := SEAFieldScalarWork.sum_bits ((input.rightMod : Int)*left) ((input.leftMod : Int)*right) (2*bits) (by omega) (by omega)
  have scaled := signed_product_bits (input.base : Int)
    ((input.rightMod : Int)*left + (input.leftMod : Int)*right) bits (2*bits+1)
    (by simpa only [Int.natAbs_natCast] using baseBits) sum
  exact SEAFieldScalarWork.sum_bits _ _ (3*bits+1) (by omega) (by omega)

def arithmeticBudget (bits : Nat) : Nat := 5*(2*(3*bits+2)+1)^2+6

theorem arithmetic_complete_cost (input : Parameters) (left right : Int) (bits : Nat)
    (traceBits : input.trace.natAbs.size ≤ bits) (baseBits : input.base.size ≤ bits)
    (leftModBits : input.leftMod.size ≤ bits) (rightModBits : input.rightMod.size ≤ bits)
    (leftBits : left.natAbs.size ≤ bits) (rightBits : right.natAbs.size ≤ bits) :
    arithmeticCost input left right ≤ arithmeticBudget bits := by
  have l := signed_product_bits (input.rightMod : Int) left bits bits
    (by simpa only [Int.natAbs_natCast] using rightModBits) leftBits
  have r := signed_product_bits (input.leftMod : Int) right bits bits
    (by simpa only [Int.natAbs_natCast] using leftModBits) rightBits
  have sum := SEAFieldScalarWork.sum_bits ((input.rightMod : Int)*left) ((input.leftMod : Int)*right) (2*bits) (by omega) (by omega)
  have scaled := signed_product_bits (input.base : Int)
    ((input.rightMod : Int)*left + (input.leftMod : Int)*right) bits (2*bits+1)
    (by simpa only [Int.natAbs_natCast] using baseBits) sum
  let wide := 3*bits+2
  have c1 := charge_bound (input.rightMod : Int) left wide
    (by simpa only [Int.natAbs_natCast] using (show input.rightMod.size ≤ wide by dsimp only [wide]; omega))
    (by dsimp only [wide]; omega)
  have c2 := charge_bound (input.leftMod : Int) right wide
    (by simpa only [Int.natAbs_natCast] using (show input.leftMod.size ≤ wide by dsimp only [wide]; omega))
    (by dsimp only [wide]; omega)
  have c3 := charge_bound ((input.rightMod : Int)*left) ((input.leftMod : Int)*right) wide
    (by dsimp only [wide]; omega) (by dsimp only [wide]; omega)
  have c4 := charge_bound (input.base : Int) ((input.rightMod : Int)*left + (input.leftMod : Int)*right) wide
    (by simpa only [Int.natAbs_natCast] using (show input.base.size ≤ wide by dsimp only [wide]; omega))
    (by dsimp only [wide]; omega)
  have c5 := charge_bound input.trace ((input.base : Int)*((input.rightMod : Int)*left + (input.leftMod : Int)*right)) wide
    (by dsimp only [wide]; omega) (by dsimp only [wide]; omega)
  dsimp only [arithmeticCost, arithmeticBudget]
  dsimp only [wide] at c1 c2 c3 c4 c5
  omega

def rangeCheck (bound : Nat) (candidate : Int) : SEAMatchRestrictionWork.Report :=
  let lowerCost := charge 0 bound + charge (-(bound : Int)) candidate + 3
  if -(bound : Int) ≤ candidate then
    ⟨decide (candidate ≤ bound), lowerCost + charge candidate bound + 2⟩
  else ⟨false, lowerCost + 1⟩

theorem range_accepted (bound : Nat) (candidate : Int) :
    (rangeCheck bound candidate).accepted = true ↔ -(bound : Int) ≤ candidate ∧ candidate ≤ bound := by
  by_cases lower : -(bound : Int) ≤ candidate <;> simp [rangeCheck, lower]

def rangeBudget (bits : Nat) : Nat := 3*(2*bits+1)^2+5

theorem range_complete_cost (bound : Nat) (candidate : Int) (bits : Nat)
    (boundBits : bound.size ≤ bits) (candidateBits : candidate.natAbs.size ≤ bits) :
    (rangeCheck bound candidate).work ≤ rangeBudget bits := by
  have negBits : (-(bound : Int)).natAbs.size ≤ bits := by simpa using boundBits
  have zero := charge_bound 0 (bound : Int) bits (by simp) (by simpa using boundBits)
  have lower := charge_bound (-(bound : Int)) candidate bits negBits candidateBits
  have upper := charge_bound candidate (bound : Int) bits candidateBits (by simpa using boundBits)
  unfold rangeCheck
  dsimp only
  split <;> dsimp only [rangeBudget] <;> omega

structure Report where
  result : Except Unit (Option Int)
  work : Nat

def compute (csharp : Bool) (input : Parameters) (left right : Int) : Report :=
  let candidate := value input left right
  let ranged := rangeCheck input.bound candidate
  let firstCost := arithmeticCost input left right + ranged.work + 3
  if ranged.accepted then
    let checked := SEAMatchRestrictionWork.scan csharp candidate input.observations
    if checked.accepted then ⟨.ok (some candidate), firstCost + checked.work + 3⟩
    else ⟨.error (), firstCost + checked.work + 2⟩
  else ⟨.ok none, firstCost + 1⟩

theorem computed_result (csharp : Bool) (input : Parameters) (left right : Int)
    (positive : ∀ item ∈ input.observations, 0 < item.ell) :
    (compute csharp input left right).result =
      if -(input.bound : Int) ≤ value input left right ∧ value input left right ≤ input.bound then
        if SEAMatchRestrictionWork.Checks (value input left right) input.observations then
          .ok (some (value input left right)) else .error ()
      else .ok none := by
  have ranged := range_accepted input.bound (value input left right)
  have checked := SEAMatchRestrictionWork.scan_accepted csharp (value input left right) input.observations positive
  by_cases inside : -(input.bound : Int) ≤ value input left right ∧ value input left right ≤ input.bound
  · have accepted := ranged.mpr inside
    by_cases passes : SEAMatchRestrictionWork.Checks (value input left right) input.observations
    · have yes := checked.mpr passes
      simp only [compute, accepted, yes, inside, passes, and_self, ite_true]
    · have no := Bool.eq_false_iff.mpr (fun yes => passes (checked.mp yes))
      simp only [compute, accepted, no, Bool.false_eq_true, inside, passes, and_self, ite_false, ite_true]
  · have rejected := Bool.eq_false_iff.mpr (fun accepted => inside (ranged.mp accepted))
    simp only [compute, rejected, Bool.false_eq_true, ite_false, inside]

theorem accepted_exact (csharp : Bool) (input : Parameters) (left right candidate : Int)
    (positive : ∀ item ∈ input.observations, 0 < item.ell) :
    (compute csharp input left right).result = .ok (some candidate) ↔
      candidate = value input left right ∧ -(input.bound : Int) ≤ candidate ∧ candidate ≤ input.bound ∧
        SEAMatchRestrictionWork.Checks candidate input.observations := by
  rw [computed_result csharp input left right positive]
  split <;> rename_i inside
  · split <;> rename_i passes <;> simp_all [eq_comm]
  · simp_all

theorem accepted_width (csharp : Bool) (input : Parameters) (left right candidate : Int)
    (positive : ∀ item ∈ input.observations, 0 < item.ell)
    (accepted : (compute csharp input left right).result = .ok (some candidate)) :
    candidate.natAbs.size ≤ input.bound.size := by
  obtain ⟨_, lower, upper, _⟩ := (accepted_exact csharp input left right candidate positive).mp accepted
  exact SEACrtMatchingWidths.signed_bits candidate input.bound lower upper

theorem no_error (csharp : Bool) (input : Parameters) (left right : Int)
    (positive : ∀ item ∈ input.observations, 0 < item.ell)
    (checks : SEAMatchRestrictionWork.Checks (value input left right) input.observations) :
    (compute csharp input left right).result ≠ .error () := by
  rw [computed_result csharp input left right positive]
  simp only [checks, ite_true]
  split <;> simp

def budget (input : Parameters) (leftBits rightBits : Nat) : Nat :=
  let bits := operandBits input leftBits rightBits
  arithmeticBudget bits + rangeBudget (3*bits+2) + SEAMatchRestrictionWork.budget input.bound.size input.observations + 6

theorem complete_cost (csharp : Bool) (input : Parameters) (left right : Int) (leftBits rightBits : Nat)
    (positive : ∀ item ∈ input.observations, 0 < item.ell)
    (leftWidth : left.natAbs.size ≤ leftBits) (rightWidth : right.natAbs.size ≤ rightBits) :
    (compute csharp input left right).work ≤ budget input leftBits rightBits := by
  let bits := operandBits input leftBits rightBits
  have traceBits : input.trace.natAbs.size ≤ bits := by dsimp only [bits, operandBits]; omega
  have baseBits : input.base.size ≤ bits := by dsimp only [bits, operandBits]; omega
  have leftModBits : input.leftMod.size ≤ bits := by dsimp only [bits, operandBits]; omega
  have rightModBits : input.rightMod.size ≤ bits := by dsimp only [bits, operandBits]; omega
  have boundBits : input.bound.size ≤ bits := by dsimp only [bits, operandBits]; omega
  have leftBits' : left.natAbs.size ≤ bits := by dsimp only [bits, operandBits]; omega
  have rightBits' : right.natAbs.size ≤ bits := by dsimp only [bits, operandBits]; omega
  have rawBits := raw_width input left right bits traceBits baseBits leftModBits rightModBits leftBits' rightBits'
  have rawCost := arithmetic_complete_cost input left right bits traceBits baseBits leftModBits rightModBits leftBits' rightBits'
  have ranged := range_complete_cost input.bound (value input left right) (3*bits+2) (by omega) rawBits
  unfold compute
  dsimp only
  split
  · rename_i accepted
    obtain ⟨lower, upper⟩ := (range_accepted input.bound (value input left right)).mp accepted
    have narrowed := SEACrtMatchingWidths.signed_bits _ input.bound lower upper
    have checked := SEAMatchRestrictionWork.complete_cost csharp (value input left right) input.observations input.bound.size positive narrowed
    split <;> dsimp only [budget] <;> dsimp only [bits] at rawCost ranged <;> omega
  · dsimp only [budget]
    dsimp only [bits] at rawCost ranged
    omega

end Cryptopals.SEAMatchCandidateWork
