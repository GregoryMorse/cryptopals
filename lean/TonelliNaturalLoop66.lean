import TonelliNaturalScan66

set_option autoImplicit false

namespace Cryptopals.TonelliNaturalLoop66

open Cryptopals.TonelliNaturalScan66 Cryptopals.TonelliRepeatedSquare66
open Cryptopals.TonelliIntegerStep66 Cryptopals.ModularArithmetic
open Cryptopals.TonelliStepInvariant66

/-- Integer outer loop matching the Python and C# update order, with explicit
    fuel for the outer iterations and the guarded inner integer scan. -/
def runFuelNat (p : Nat) : Nat → Nat → Nat → Nat → Nat → Option Nat
  | 0, root, residue, _, _ =>
      if residue = 1 then some root else none
  | fuel + 1, root, residue, factor, exponent =>
      if residue = 1 then some root
      else
        let index := (scanIndexNat p residue exponent).1
        if index < exponent then
          let adj := powMod factor (2 ^ (exponent - index - 1)) p
          runFuelNat p fuel (root * adj % p)
            (residue * adj * adj % p) (adj * adj % p) index
        else none

/-- Every bounded integer state has exactly the same field-level control
    flow and state updates as the executable field loop. -/
theorem runFuelNat_refines (p : Nat) [Fact p.Prime] (fuel : Nat) :
    ∀ root residue factor exponent : Nat,
      root < p → residue < p → factor < p →
      Option.map (fun result : Nat => (result : ZMod p))
          (runFuelNat p fuel root residue factor exponent) =
        runFuel fuel (root : ZMod p) (residue : ZMod p)
          (factor : ZMod p) exponent := by
  induction fuel with
  | zero =>
      intro root residue factor exponent _ residueBound _
      by_cases done : residue = 1
      · simp [runFuelNat, runFuel, done]
      · have fieldNotDone : (residue : ZMod p) ≠ 1 := by
          intro equal
          exact done ((cast_one_iff p residue residueBound).mp equal)
        simp [runFuelNat, runFuel, done, fieldNotDone]
  | succ fuel ih =>
      intro root residue factor exponent rootBound residueBound factorBound
      by_cases done : residue = 1
      · simp [runFuelNat, runFuel, done]
      · have fieldNotDone : (residue : ZMod p) ≠ 1 := by
          intro equal
          exact done ((cast_one_iff p residue residueBound).mp equal)
        let index := (scanIndexNat p residue exponent).1
        have scanHead : index =
            (scanIndex (residue : ZMod p) exponent).1 := by
          have matched := (scanIndexNat_refines p residue exponent residueBound).1
          exact congrArg Prod.fst matched
        by_cases within : index < exponent
        · have fieldWithin :
            (scanIndex (residue : ZMod p) exponent).1 < exponent := by
            rw [← scanHead]
            exact within
          let adj := powMod factor (2 ^ (exponent - index - 1)) p
          obtain ⟨rootCast, residueCast, factorCast⟩ :=
            integer_updates_refine p root residue factor factorBound exponent index
          obtain ⟨nextRootBound, nextResidueBound, nextFactorBound⟩ :=
            integer_updates_bounded p root residue factor exponent index
          have next := ih (root * adj % p) (residue * adj * adj % p)
            (adj * adj % p) index nextRootBound nextResidueBound nextFactorBound
          rw [rootCast, residueCast, factorCast] at next
          simpa only [runFuelNat, runFuel, done, fieldNotDone,
            ite_false, scanHead, within, fieldWithin, ite_true, adj, index]
            using next
        · have fieldOutside :
            ¬(scanIndex (residue : ZMod p) exponent).1 < exponent := by
            rw [← scanHead]
            exact within
          have outsideNat :
              ¬(scanIndexNat p residue exponent).1 < exponent := within
          simp only [runFuelNat, runFuel, done, fieldNotDone,
            ite_false, outsideNat, fieldOutside, Option.map_none]

/-- A successful integer run returns a canonical residue below `p`, since
    both initialization and every assignment preserve that range. -/
theorem runFuelNat_result_bounded (p : Nat) [Fact p.Prime] (fuel : Nat) :
    ∀ root residue factor exponent result : Nat,
      root < p → residue < p → factor < p →
      runFuelNat p fuel root residue factor exponent = some result →
      result < p := by
  induction fuel with
  | zero =>
      intro root residue factor exponent result rootBound _ _ computed
      by_cases done : residue = 1
      · simp only [runFuelNat, done, ite_true, Option.some.injEq] at computed
        subst result
        exact rootBound
      · simp only [runFuelNat, done, ite_false] at computed
        cases computed
  | succ fuel ih =>
      intro root residue factor exponent result rootBound _ _ computed
      by_cases done : residue = 1
      · simp only [runFuelNat, done, ite_true, Option.some.injEq] at computed
        subst result
        exact rootBound
      · let index := (scanIndexNat p residue exponent).1
        by_cases within : index < exponent
        · let adj := powMod factor (2 ^ (exponent - index - 1)) p
          have nextBounds := integer_updates_bounded p root residue factor
            exponent index
          obtain ⟨nextRootBound, nextResidueBound, nextFactorBound⟩ :=
            nextBounds
          have nextComputed : runFuelNat p fuel (root * adj % p)
              (residue * adj * adj % p) (adj * adj % p) index =
                some result := by
            simpa only [runFuelNat, done, ite_false, within, ite_true,
              index, adj] using computed
          exact ih _ _ _ _ _ nextRootBound nextResidueBound
            nextFactorBound nextComputed
        · have outside :
            ¬(scanIndexNat p residue exponent).1 < exponent := within
          simp only [runFuelNat, done, ite_false, outside] at computed
          cases computed

/-- The integer final sign choice is the canonical field sign choice.
    Zero is handled explicitly because `p-0` is not a field representative. -/
theorem natural_min_cast (p : Nat) [Fact p.Prime]
    (root : Nat) (rootBound : root < p) :
    ((min root (p - root) : Nat) : ZMod p) =
      if (root : ZMod p).val ≤ (-(root : ZMod p)).val then
        (root : ZMod p) else -(root : ZMod p) := by
  have rootVal : (root : ZMod p).val = root :=
    ZMod.val_natCast_of_lt rootBound
  by_cases zero : root = 0
  · simp [zero]
  · have fieldNonzero : (root : ZMod p) ≠ 0 := by
      intro equal
      have values := congrArg ZMod.val equal
      have rootZero : root = 0 := by
        simpa only [rootVal, ZMod.val_zero] using values
      exact zero rootZero
    have negVal : (-(root : ZMod p)).val = p - root := by
      rw [ZMod.neg_val]
      simp [fieldNonzero, rootVal]
    have subCast : ((p - root : Nat) : ZMod p) =
        -(root : ZMod p) := by
      rw [Nat.cast_sub (Nat.le_of_lt rootBound), ZMod.natCast_self]
      simp
    by_cases smaller : root ≤ p - root
    · have fieldSmaller : (root : ZMod p).val ≤
          (-(root : ZMod p)).val := by
        simpa only [rootVal, negVal] using smaller
      rw [Nat.min_eq_left smaller]
      rw [ite_eq_left fieldSmaller]
    · have reverse : p - root ≤ root := by omega
      have fieldLarger : ¬(root : ZMod p).val ≤
          (-(root : ZMod p)).val := by
        simpa only [rootVal, negVal] using smaller
      rw [Nat.min_eq_right reverse, subCast]
      rw [ite_eq_right fieldLarger]

end Cryptopals.TonelliNaturalLoop66
