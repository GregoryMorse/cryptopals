import AffinePointArithmetic
import SubgroupArithmetic57

set_option autoImplicit false

/-! The actual extended-Euclid inverse supplies affine division. On a
prime field every nonzero denominator succeeds; zero rejects exactly.
No inverse operation from a software library is used by the program. -/
namespace Cryptopals.AffineManualInverse

variable (p : Nat) [Fact (Nat.Prime p)]

def inverse (value : ZMod p) : Option (ZMod p) :=
  (Cryptopals.SubgroupArithmetic57.inverse value.val p).map (fun answer : Int => (answer : ZMod p))

theorem inverse_nonzero (value : ZMod p) (nonzero : value ≠ 0) : inverse p value = some value⁻¹ := by
  have coprime : value.val.Coprime p := (ZMod.isUnit_iff_coprime value.val p).1 (by
    rw [ZMod.natCast_zmod_val]
    exact isUnit_iff_ne_zero.mpr nonzero)
  obtain ⟨answer, found, equation⟩ := Cryptopals.SubgroupArithmetic57.inverse_correct value.val p
    (Fact.out : Nat.Prime p).one_lt coprime
  have equation' : value * (answer : ZMod p) = 1 := by simpa only [ZMod.natCast_zmod_val] using equation
  have same : (answer : ZMod p) = value⁻¹ := by
    apply mul_left_cancel₀ nonzero
    rw [equation', mul_inv_cancel₀ nonzero]
  simp only [inverse, found, Option.map_some, same]

theorem inverse_zero : inverse p 0 = none := by
  have notCoprime : ¬(0 : Nat).Coprime p := by
    simpa only [Nat.coprime_zero_left] using (Fact.out : Nat.Prime p).ne_one
  simp only [inverse, ZMod.val_zero, Cryptopals.SubgroupArithmetic57.inverse_rejects_non_coprime 0 p notCoprime,
    Option.map_none]

theorem inverse_none_iff (value : ZMod p) : inverse p value = none ↔ value = 0 := by
  by_cases zero : value = 0
  · simp only [zero, inverse_zero, iff_self]
  · simp only [inverse_nonzero p value zero, Option.some_ne_none, zero]

theorem inverse_some_iff (value answer : ZMod p) :
    inverse p value = some answer ↔ value ≠ 0 ∧ answer = value⁻¹ := by
  by_cases zero : value = 0
  · simp [zero, inverse_zero]
  · rw [inverse_nonzero p value zero, Option.some.injEq]
    exact ⟨fun same => ⟨zero, same.symm⟩, fun correct => correct.2.symm⟩

def divide (numerator denominator : ZMod p) : Except Unit (ZMod p) :=
  match inverse p denominator with
  | none => .error ()
  | some factor => .ok (numerator * factor)

theorem divide_exact (numerator denominator : ZMod p) (nonzero : denominator ≠ 0) :
    divide p numerator denominator = .ok (numerator / denominator) := by
  rw [divide, inverse_nonzero p denominator nonzero]
  rfl

theorem divide_rejects_zero (numerator : ZMod p) : divide p numerator 0 = .error () := by
  rw [divide, inverse_zero]

theorem signed_normalization (value : Int) : (value : ZMod p).val = (value % (p : Int)).toNat := by
  have law := ZMod.val_intCast (n := p) value
  omega

theorem inverse_signed_source (value : Int) :
    inverse p (value : ZMod p) =
      (Cryptopals.SubgroupArithmetic57.inverse (value % (p : Int)).toNat p).map
        (fun answer : Int => (answer : ZMod p)) := by
  rw [inverse, signed_normalization p value]

end Cryptopals.AffineManualInverse
