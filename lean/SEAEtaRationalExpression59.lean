import Mathlib.Tactic

set_option autoImplicit false

/-! Denominator-aware rational expressions for the source's straight-line
eta proposal and finite kernel loops. Compiling an expression produces a
polynomial numerator and denominator, together with every intermediate
inverse guard. These guards cannot be discarded just because cancellation
would make the final rational function look regular. -/
namespace Cryptopals.SEAEtaRationalExpression59

inductive Expression (R : Type*) where
  | atom : R → Expression R
  | add : Expression R → Expression R → Expression R
  | mul : Expression R → Expression R → Expression R
  | neg : Expression R → Expression R
  | inv : Expression R → Expression R

variable {R F : Type*} [CommRing R] [Field F]

def value (f : R →+* F) : Expression R → F
  | .atom a => f a
  | .add a b => value f a+value f b
  | .mul a b => value f a*value f b
  | .neg a => -value f a
  | .inv a => (value f a)⁻¹

def fraction : Expression R → R × R
  | .atom a => (a,1)
  | .add a b =>
      let left := fraction a
      let right := fraction b
      (left.1*right.2+right.1*left.2,left.2*right.2)
  | .mul a b =>
      let left := fraction a
      let right := fraction b
      (left.1*right.1,left.2*right.2)
  | .neg a => (-(fraction a).1,(fraction a).2)
  | .inv a => ((fraction a).2,(fraction a).1)

def guards : Expression R → List R
  | .atom _ => []
  | .add a b => guards a ++ guards b
  | .mul a b => guards a ++ guards b
  | .neg a => guards a
  | .inv a => (fraction a).1 :: guards a

def Good (f : R →+* F) (e : Expression R) : Prop := ∀ a ∈ guards e, f a ≠ 0

theorem good_add (f : R →+* F) (a b : Expression R) :
    Good f (.add a b) ↔ Good f a ∧ Good f b := by simp [Good, guards, or_imp, forall_and]

theorem good_mul (f : R →+* F) (a b : Expression R) :
    Good f (.mul a b) ↔ Good f a ∧ Good f b := by simp [Good, guards, or_imp, forall_and]

theorem good_neg (f : R →+* F) (a : Expression R) :
    Good f (.neg a) ↔ Good f a := Iff.rfl

theorem good_inv (f : R →+* F) (a : Expression R) :
    Good f (.inv a) ↔ f (fraction a).1 ≠ 0 ∧ Good f a := by simp [Good, guards]

theorem denominator_nonzero (f : R →+* F) (e : Expression R) (good : Good f e) :
    f (fraction e).2 ≠ 0 := by
  induction e with
  | atom a => simp [fraction]
  | add a b ha hb =>
    rw [good_add] at good
    exact (map_mul f _ _).trans_ne (mul_ne_zero (ha good.1) (hb good.2))
  | mul a b ha hb =>
    rw [good_mul] at good
    exact (map_mul f _ _).trans_ne (mul_ne_zero (ha good.1) (hb good.2))
  | neg a ha => exact ha good
  | inv a _ => exact (good_inv f a).mp good |>.1

theorem value_eq_fraction (f : R →+* F) (e : Expression R) (good : Good f e) :
    value f e = f (fraction e).1 / f (fraction e).2 := by
  induction e with
  | atom a => simp [value, fraction]
  | add a b ha hb =>
    rw [good_add] at good
    rw [value, ha good.1, hb good.2]
    simp only [fraction, map_add, map_mul]
    field_simp [denominator_nonzero f a good.1, denominator_nonzero f b good.2]
  | mul a b ha hb =>
    rw [good_mul] at good
    rw [value, ha good.1, hb good.2]
    simp only [fraction, map_mul]
    exact div_mul_div_comm _ _ _ _
  | neg a ha =>
    rw [value, ha good]
    simp [fraction, neg_div]
  | inv a ha =>
    rw [value, ha ((good_inv f a).mp good).2]
    simp [fraction, inv_div]

theorem value_zero_iff (f : R →+* F) (e : Expression R) (good : Good f e) :
    value f e = 0 ↔ f (fraction e).1 = 0 := by
  rw [value_eq_fraction f e good, div_eq_zero_iff]
  simp only [denominator_nonzero f e good, or_false]

theorem inverse_guard_iff (f : R →+* F) (e : Expression R) :
    Good f (.inv e) ↔ Good f e ∧ value f e ≠ 0 := by
  rw [good_inv]
  constructor
  · rintro ⟨nonzero, good⟩
    exact ⟨good, fun zero => nonzero ((value_zero_iff f e good).mp zero)⟩
  · rintro ⟨good, nonzero⟩
    exact ⟨fun zero => nonzero ((value_zero_iff f e good).mpr zero), good⟩

def clearedDifference (left right : Expression R) : R :=
  (fraction left).1*(fraction right).2-(fraction right).1*(fraction left).2

/-- Equality of guarded source expressions is exactly a polynomial
identity after cross multiplication, over the original coefficient ring. -/
theorem values_eq_iff_cleared (f : R →+* F) (left right : Expression R)
    (leftGood : Good f left) (rightGood : Good f right) :
    value f left = value f right ↔ f (clearedDifference left right) = 0 := by
  rw [value_eq_fraction f left leftGood, value_eq_fraction f right rightGood,
    div_eq_div_iff (denominator_nonzero f left leftGood) (denominator_nonzero f right rightGood)]
  simp only [clearedDifference, map_sub, map_mul, sub_eq_zero]

/-- Every nested inverse used by the source remains an explicit guard
when a cleared characteristic-zero identity is used in another field. -/
theorem values_eq_of_cleared {S : Type*} [Field S] (f : R →+* S)
    (left right : Expression R) (leftGood : Good f left) (rightGood : Good f right)
    (identity : f (clearedDifference left right) = 0) : value f left = value f right :=
  (values_eq_iff_cleared f left right leftGood rightGood).mpr identity

end Cryptopals.SEAEtaRationalExpression59
