import SEAEtaRationalExpression59
import Mathlib.Algebra.Group.Units.Basic

set_option autoImplicit false
set_option maxHeartbeats 1200000

/-! Check rational-expression inverses in a commutative quotient ring.
Success implies every inverse guard at every field-valued quotient root;
testing one selected root or merely squarefreeness is not sufficient. -/
namespace Cryptopals.SEAUnitCheckedExpression59

open SEAEtaRationalExpression59

variable {R Q F : Type*} [CommRing R] [CommRing Q] [Field F]

noncomputable def checkedInverse (x : Q) : Option Q := by
  classical
  exact if unit : IsUnit x then some (↑unit.unit⁻¹) else none

theorem checked_inverse_some (x inverse : Q) (accepted : checkedInverse x=some inverse) :
    x*inverse=1 := by
  classical
  by_cases unit : IsUnit x
  · have same : ↑unit.unit⁻¹=inverse := Option.some.inj (by
      simpa only [checkedInverse,dite_eq_left unit] using accepted)
    rw [← same]
    exact unit.mul_val_inv
  · simp only [checkedInverse,dite_eq_right unit] at accepted
    contradiction

theorem checked_inverse_field (g : Q →+* F) (x inverse : Q)
    (accepted : checkedInverse x=some inverse) :
    g x≠0 ∧ g inverse=(g x)⁻¹ := by
  have product := congrArg g (checked_inverse_some x inverse accepted)
  rw [map_mul,map_one] at product
  have nonzero : g x≠0 := by intro zero; rw [zero,zero_mul] at product; exact zero_ne_one product
  refine ⟨nonzero,?_⟩
  apply mul_left_cancel₀ nonzero
  rw [product,mul_inv_cancel₀ nonzero]

theorem checked_inverse_iff_product (x inverse : Q) : checkedInverse x=some inverse ↔ x*inverse=1 := by
  constructor
  · exact checked_inverse_some x inverse
  · intro product
    classical
    have unit : IsUnit x := isUnit_iff_exists_inv.mpr ⟨inverse,product⟩
    rw [checkedInverse,dite_eq_left unit]
    congr 1
    calc
      ↑unit.unit⁻¹ = ↑unit.unit⁻¹*(x*inverse) := by rw [product,mul_one]
      _ = (↑unit.unit⁻¹*x)*inverse := by ring
      _ = inverse := by rw [unit.val_inv_mul,one_mul]

noncomputable def checkedValue (f : R →+* Q) : Expression R → Option Q
  | .atom a => some (f a)
  | .add a b => match checkedValue f a, checkedValue f b with
    | some x, some y => some (x+y)
    | _, _ => none
  | .mul a b => match checkedValue f a, checkedValue f b with
    | some x, some y => some (x*y)
    | _, _ => none
  | .neg a => match checkedValue f a with
    | some x => some (-x)
    | none => none
  | .inv a => match checkedValue f a with
    | some x => checkedInverse x
    | none => none

theorem checked_value_field (f : R →+* Q) (g : Q →+* F)
    (e : Expression R) (result : Q) (accepted : checkedValue f e=some result) :
    Good (g.comp f) e ∧ g result=value (g.comp f) e := by
  induction e generalizing result with
  | atom a =>
    have same : f a=result := Option.some.inj accepted
    refine ⟨by simp [Good,guards],?_⟩
    rw [← same]
    rfl
  | add a b ha hb =>
    cases left : checkedValue f a with
    | none => simp only [checkedValue,left] at accepted; contradiction
    | some qa =>
      cases right : checkedValue f b with
      | none => simp only [checkedValue,left,right] at accepted; contradiction
      | some qb =>
        have same : qa+qb=result := Option.some.inj (by
          simpa only [checkedValue,left,right] using accepted)
        obtain ⟨aGood,aValue⟩ := ha qa left
        obtain ⟨bGood,bValue⟩ := hb qb right
        refine ⟨(good_add _ a b).mpr ⟨aGood,bGood⟩,?_⟩
        rw [← same,map_add,aValue,bValue]
        rfl
  | mul a b ha hb =>
    cases left : checkedValue f a with
    | none => simp only [checkedValue,left] at accepted; contradiction
    | some qa =>
      cases right : checkedValue f b with
      | none => simp only [checkedValue,left,right] at accepted; contradiction
      | some qb =>
        have same : qa*qb=result := Option.some.inj (by
          simpa only [checkedValue,left,right] using accepted)
        obtain ⟨aGood,aValue⟩ := ha qa left
        obtain ⟨bGood,bValue⟩ := hb qb right
        refine ⟨(good_mul _ a b).mpr ⟨aGood,bGood⟩,?_⟩
        rw [← same,map_mul,aValue,bValue]
        rfl
  | neg a ha =>
    cases child : checkedValue f a with
    | none => simp only [checkedValue,child] at accepted; contradiction
    | some qa =>
      have same : -qa=result := Option.some.inj (by
        simpa only [checkedValue,child] using accepted)
      obtain ⟨aGood,aValue⟩ := ha qa child
      refine ⟨(good_neg _ a).mpr aGood,?_⟩
      rw [← same,map_neg,aValue]
      rfl
  | inv a ha =>
    cases child : checkedValue f a with
    | none => simp only [checkedValue,child] at accepted; contradiction
    | some qa =>
      have inverse : checkedInverse qa=some result := by
        simpa only [checkedValue,child] using accepted
      obtain ⟨aGood,aValue⟩ := ha qa child
      obtain ⟨nonzero,inverseValue⟩ := checked_inverse_field g qa result inverse
      refine ⟨(inverse_guard_iff _ a).mpr ⟨aGood,?_⟩,?_⟩
      · rw [← aValue]
        exact nonzero
      · rw [inverseValue,aValue]
        rfl

end Cryptopals.SEAUnitCheckedExpression59
