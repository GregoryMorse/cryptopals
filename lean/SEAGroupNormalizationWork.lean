import SEAGroupEntryWork
import SEAFieldInverseWork
import SEAPointRhsWork

set_option autoImplicit false
set_option Elab.async false

/-! Additional literal host normalization fees around the established
affine arithmetic core. The finite operand catalogue pays both slope
branches; the current signed inverse pays its own full raw-input fee.
Thus a cheap field-operation or inverse callback is not a price premise. -/
namespace Cryptopals.SEAGroupNormalizationWork

open AffinePointArithmetic AffineFormulaFootprint

def catalogue (csharp : Bool) (p : Nat) (a : Int) (state : Coordinates) : Nat :=
  ((footprint p a state).map (SEAFieldScalarWork.normalizeCost csharp p)).sum

def catalogueBudget (p : Nat) : Nat := 26 * SEAFieldScalarWork.normalizeBudget p (3 * p.size + 4)

theorem catalogue_length (p : Nat) (a : Int) (state : Coordinates) : (footprint p a state).length = 26 := rfl

theorem normalizations_bound (csharp : Bool) (p height : Nat) (values : List Int) (positive : 0 < p)
    (bounded : ∀ value ∈ values, value.natAbs.size ≤ height) :
    (values.map (SEAFieldScalarWork.normalizeCost csharp p)).sum ≤
      values.length * SEAFieldScalarWork.normalizeBudget p height := by
  induction values with
  | nil => simp
  | cons value rest ih =>
      have first := SEAFieldScalarWork.normalize_complete_cost csharp p height positive value
        (bounded value List.mem_cons_self)
      have later := ih (fun value member => bounded value (List.mem_cons_of_mem _ member))
      simp only [List.map_cons, List.sum_cons, List.length_cons, Nat.add_mul, Nat.one_mul]
      omega

theorem catalogue_complete_cost (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)] (a : Int) (state : Coordinates)
    (bounded : Bounded p state) (aBound : |a| ≤ p) : catalogue csharp p a state ≤ catalogueBudget p := by
  have price := normalizations_bound csharp p (3 * p.size + 4) (footprint p a state) (Fact.out : Nat.Prime p).pos
    (footprint_binary_size p p.size a state bounded aBound (Nat.lt_size_self p))
  simpa only [catalogue, catalogueBudget, catalogue_length] using price

def addition (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)] (a : Int) (b : ZMod p) :
    (curve (a : ZMod p) b).Point → (curve (a : ZMod p) b).Point → Nat
  | .zero, _ => 1
  | _, .zero => 1
  | .some x₁ y₁ _, .some x₂ y₂ _ =>
      let doubled := (x₁, y₁) = (x₂, y₂)
      let denominator := if doubled then 2 * y₁ else x₂ - x₁
      let factor := (AffineManualInverse.inverse p denominator).getD 0
      let numerator := if doubled then 3 * x₁ * x₁ + (a : ZMod p) else y₂ - y₁
      let slope := numerator * factor
      let x₃ := slope * slope - x₁ - x₂
      let state : Coordinates := ⟨x₁.val, y₁.val, x₂.val, y₂.val, factor.val, slope.val, x₃.val⟩
      let rawDenominator := if doubled then 2 * (y₁.val : Int) else (x₂.val : Int) - x₁.val
      catalogue csharp p a state + (SEAFieldInverseWork.compute csharp p rawDenominator).work + 4

def additionBudget (p : Nat) : Nat := catalogueBudget p + SEAFieldInverseWork.budget p (3 * p.size + 4) + 4

theorem addition_complete_cost (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)] (a : Int) (b : ZMod p)
    (aBound : |a| ≤ p) (left right : (curve (a : ZMod p) b).Point) :
    addition csharp p a b left right ≤ additionBudget p := by
  cases left with
  | zero => change 1 ≤ additionBudget p; unfold additionBudget; omega
  | some x₁ y₁ onLeft =>
      cases right with
      | zero => change 1 ≤ additionBudget p; unfold additionBudget; omega
      | some x₂ y₂ onRight =>
          let doubled := (x₁, y₁) = (x₂, y₂)
          let denominator := if doubled then 2 * y₁ else x₂ - x₁
          let factor := (AffineManualInverse.inverse p denominator).getD 0
          let numerator := if doubled then 3 * x₁ * x₁ + (a : ZMod p) else y₂ - y₁
          let slope := numerator * factor
          let x₃ := slope * slope - x₁ - x₂
          let state : Coordinates := ⟨x₁.val, y₁.val, x₂.val, y₂.val, factor.val, slope.val, x₃.val⟩
          let rawDenominator : Int := if doubled then 2 * (y₁.val : Int) else (x₂.val : Int) - x₁.val
          have bounded : Bounded p state := ⟨(ZMod.val_lt _).le, (ZMod.val_lt _).le, (ZMod.val_lt _).le,
            (ZMod.val_lt _).le, (ZMod.val_lt _).le, (ZMod.val_lt _).le, (ZMod.val_lt _).le⟩
          have site : rawDenominator ∈ footprint p a state := by
            dsimp only [rawDenominator]
            split <;> simp [footprint, state]
          have rawBits := footprint_binary_size p p.size a state bounded aBound (Nat.lt_size_self p) _ site
          have normalization := catalogue_complete_cost csharp p a state bounded aBound
          have inverse := SEAFieldInverseWork.complete_cost csharp p (3 * p.size + 4) rawDenominator rawBits
          change catalogue csharp p a state + (SEAFieldInverseWork.compute csharp p rawDenominator).work + 4 ≤ _
          unfold additionBudget
          omega

def membership (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)] (a b : Int) :
    (curve (a : ZMod p) (b : ZMod p)).Point → Nat
  | .zero => 1
  | .some x y _ => SEAFieldScalarWork.normalizeCost csharp p
      ((y.val : Int) * y.val - SEAPointRhsWork.rhs a b x.val) + 2

def membershipBudget (p : Nat) : Nat := SEAFieldScalarWork.normalizeBudget p (3 * p.size + 3) + 2

theorem membership_complete_cost (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)] (a b : Int)
    (aCanonical : 0 ≤ a ∧ a < p) (bCanonical : 0 ≤ b ∧ b < p)
    (point : (curve (a : ZMod p) (b : ZMod p)).Point) : membership csharp p a b point ≤ membershipBudget p := by
  cases point with
  | zero => change 1 ≤ membershipBudget p; unfold membershipBudget; omega
  | some x y onCurve =>
      have xBits := Nat.size_le_size (ZMod.val_lt x).le
      have yBits : (y.val : Int).natAbs.size ≤ p.size := by simpa only [Int.natAbs_natCast] using Nat.size_le_size (ZMod.val_lt y).le
      have aBits := SchoofCrtStepWork.canonical_bits a p p.size aCanonical (Nat.le_refl _)
      have bBits := SchoofCrtStepWork.canonical_bits b p p.size bCanonical (Nat.le_refl _)
      have rhsBits := (SEAPointRhsWork.raw_temporaries a b x.val p.size xBits aBits bBits).2.2.2.2
      have square := SchoofCrtStepWork.signed_product_bits (y.val : Int) y.val p.size p.size yBits yBits
      have residual := SEAFieldScalarWork.sum_bits ((y.val : Int) * y.val) (-SEAPointRhsWork.rhs a b x.val)
        (3 * p.size + 2) (by omega) (by simpa only [Int.natAbs_neg] using rhsBits)
      have price := SEAFieldScalarWork.normalize_complete_cost csharp p (3 * p.size + 3) (Fact.out : Nat.Prime p).pos
        ((y.val : Int) * y.val - SEAPointRhsWork.rhs a b x.val) (by simpa only [sub_eq_add_neg] using residual)
      change _ + 2 ≤ _
      unfold membershipBudget
      omega

def negation (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)] (a b : ZMod p) : (curve a b).Point → Nat
  | .zero => 1
  | .some _ y _ => SEAFieldScalarWork.normalizeCost csharp p (-(y.val : Int)) + 2

def negationBudget (p : Nat) : Nat := SEAFieldScalarWork.normalizeBudget p p.size + 2

theorem negation_complete_cost (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)] (a b : ZMod p) (point : (curve a b).Point) :
    negation csharp p a b point ≤ negationBudget p := by
  cases point with
  | zero => change 1 ≤ negationBudget p; unfold negationBudget; omega
  | some x y onCurve =>
      have bits : (-(y.val : Int)).natAbs.size ≤ p.size := by
        simpa only [Int.natAbs_neg, Int.natAbs_natCast] using Nat.size_le_size (ZMod.val_lt y).le
      have price := SEAFieldScalarWork.normalize_complete_cost csharp p p.size (Fact.out : Nat.Prime p).pos (-(y.val : Int)) bits
      change _ + 2 ≤ _
      unfold negationBudget
      omega

end Cryptopals.SEAGroupNormalizationWork
