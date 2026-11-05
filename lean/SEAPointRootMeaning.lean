import SEAPointRhsWork

set_option autoImplicit false
set_option Elab.async false

/-! The host selects the smaller canonical root. Both field roots are
characterized, including the coincident pair at zero. No root-existence
assumption is used to make a bounded search complete. -/
namespace Cryptopals.SEAPointRootMeaning

open SEATonelliSource59 SEAManualSquareRoot59

theorem canonical_minimum (p : Nat) [Fact (Nat.Prime p)] (root : ZMod p) :
    canonicalRoot p root ≤ p - canonicalRoot p root := by
  have under := ZMod.val_lt root
  have left := Nat.min_le_left root.val (p - root.val)
  have right := Nat.min_le_right root.val (p - root.val)
  unfold canonicalRoot
  omega

theorem manual_minimum (p : Nat) [Fact (Nat.Prime p)] (large : 2 < p) (limit : Nat)
    (value : ZMod p) (root : Nat) (returned : manualRoot p limit value = .ok (some root)) : root ≤ p - root := by
  rw [manualRoot, ite_eq_right (by omega : p ≠ 2)] at returned
  by_cases zero : value = 0
  · rw [ite_eq_left zero] at returned
    have same := Option.some.inj (Except.ok.inj returned)
    subst root
    omega
  · rw [ite_eq_right zero] at returned
    by_cases rejected : value^((p-1)/2) ≠ 1
    · rw [ite_eq_left rejected] at returned
      cases Except.ok.inj returned
    · rw [ite_eq_right rejected] at returned
      by_cases shortcut : p % 4 = 3
      · rw [ite_eq_left shortcut] at returned
        have same := Option.some.inj (Except.ok.inj returned)
        rw [← same]
        exact canonical_minimum p _
      · rw [ite_eq_right shortcut] at returned
        cases scanned : SEATonelliParameters59.nonresidueScan p limit 2 with
        | none => simp only [scanned] at returned; cases returned
        | some candidate =>
            rw [scanned] at returned
            dsimp only at returned
            cases completed : SEATonelliLoop59.run (tonelliState p value candidate) with
            | none => simp only [completed] at returned; cases returned
            | some result =>
                rw [completed] at returned
                have same := Option.some.inj (Except.ok.inj returned)
                rw [← same]
                exact canonical_minimum p _

theorem returned_minimum (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)] (large : 2 < p)
    (a b : Int) (x y : Nat) (returned : (SEAPointRhsWork.compute csharp p a b x).value = .ok (some y)) :
    y ≤ p - y := by
  rw [SEAPointRhsWork.source_value] at returned
  exact manual_minimum p large p.size _ y returned

theorem all_roots (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)] (a b : Int) (x y other : Nat)
    (returned : (SEAPointRhsWork.compute csharp p a b x).value = .ok (some y)) (otherRange : other < p) :
    (other : ZMod p)^2 = (x : ZMod p)^3 + (a : ZMod p) * x + b ↔
      other = y ∨ other = (p - y) % p := by
  obtain ⟨square, yRange⟩ := SEAPointRhsWork.returned_root csharp p a b x y returned
  have negative : ((p - y : Nat) : ZMod p) = -(y : ZMod p) := by
    rw [Nat.cast_sub (by omega : y ≤ p), ZMod.natCast_self, zero_sub]
  constructor
  · intro verified
    have product : ((other : ZMod p) - y) * (other + y) = 0 := by
      calc
        _ = (other : ZMod p)^2 - (y : ZMod p)^2 := by ring
        _ = 0 := by rw [verified, square, sub_self]
    rcases mul_eq_zero.mp product with same | opposite
    · left
      have equal := sub_eq_zero.mp same
      simpa only [ZMod.val_natCast, Nat.mod_eq_of_lt otherRange, Nat.mod_eq_of_lt yRange] using congrArg ZMod.val equal
    · right
      have equal := eq_neg_of_add_eq_zero_left opposite
      simpa only [ZMod.val_natCast, Nat.mod_eq_of_lt otherRange] using congrArg ZMod.val (equal.trans negative.symm)
  · intro paired
    rcases paired with same | opposite
    · subst other; exact square
    · rw [opposite]
      have cast : (((p - y) % p : Nat) : ZMod p) = -(y : ZMod p) := by
        simpa using negative
      rw [cast, neg_sq, square]

end Cryptopals.SEAPointRootMeaning
