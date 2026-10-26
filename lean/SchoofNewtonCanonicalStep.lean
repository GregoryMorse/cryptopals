import SchoofFixedCanonicalArrays

set_option autoImplicit false

/-! The two literal native Newton policies: raw Python convolutions,
and normalized C# products followed by fixed-width zero padding. Every
stored correction/cache cell is canonical, including retained high zeros. -/
namespace Cryptopals.SchoofNewtonCanonicalStep

open Polynomial SchoofIntBridge SchoofTorsionRing SchoofCanonicalCoefficients
open SchoofFixedCanonicalArrays SchoofNewtonListBridge SchoofNewtonInverse

def product (csharp : Bool) (p : Nat) (left right : List Int) : List Int :=
  if csharp then normalizeFieldArray p (SchoofKaratsubaSource.run left right) else SchoofKaratsubaSource.run left right

def retain (csharp : Bool) (p width : Nat) (values : List Int) : List Int :=
  if csharp then paddedTake width (normalizeFieldArray p values) else reduceIntegerCoefficients p (values.take width)

def correction (csharp : Bool) (p : Nat) (a inverse : List Int) (width : Nat) : List Int :=
  let multiplied := product csharp p (a.take width) inverse
  cells p width (fun index => (if index=0 then 2 else 0)-cell multiplied index)

def step (csharp : Bool) (p : Nat) (a inverse : List Int) (width : Nat) : List Int :=
  retain csharp p width (SchoofKaratsubaSource.run inverse (correction csharp p a inverse width))

theorem correction_length (csharp : Bool) (p : Nat) (a inverse : List Int) (width : Nat) :
    (correction csharp p a inverse width).length=width := cells_length p width _

theorem correction_canonical (csharp : Bool) (p : Nat) (positive : 0<p) (a inverse : List Int) (width : Nat) :
    Canonical p (correction csharp p a inverse width) := cells_canonical p width positive _

theorem raw_growth_has_width (csharp : Bool) (p : Nat) (a inverse : List Int) (width : Nat)
    (positive : 0 < inverse.length) (widthPositive : 0<width) :
    width ≤ (SchoofKaratsubaSource.run inverse (correction csharp p a inverse width)).length := by
  rw [SchoofKaratsubaSource.run_length,correction_length]
  unfold SchoofKaratsubaShape.span
  simp only [show inverse.length≠0 by omega,show width≠0 by omega,false_or,↓reduceIte]
  omega

theorem step_length (csharp : Bool) (p : Nat) (a inverse : List Int) (width : Nat)
    (positive : 0 < inverse.length) (widthPositive : 0<width) : (step csharp p a inverse width).length=width := by
  cases csharp
  · have enough := raw_growth_has_width false p a inverse width positive widthPositive
    change (reduceIntegerCoefficients p ((SchoofKaratsubaSource.run inverse (correction false p a inverse width)).take width)).length=width
    simp only [reduceIntegerCoefficients,List.length_map,List.length_take,Nat.min_eq_left enough]
  · exact paddedTake_length width _

theorem step_canonical (csharp : Bool) (p : Nat) (positive : 0<p) (a inverse : List Int) (width : Nat) :
    Canonical p (step csharp p a inverse width) := by
  cases csharp
  · exact mapped_canonical p positive _
  · exact padded_canonical p positive width _ (normalized_canonical p positive _)

theorem product_denotation (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)] (left right : List Int) :
    denote p (product csharp p left right)=denote p left*denote p right := by
  cases csharp
  · exact SchoofKaratsubaSource.cast_run_polynomial p left right
  · exact (normalizeFieldArray_polynomial p _).trans (SchoofKaratsubaSource.cast_run_polynomial p left right)

theorem take_denotation (p : Nat) [Fact (Nat.Prime p)] (values : List Int) (width : Nat) :
    denote p (values.take width)=truncate width (denote p values) := by
  rw [denote,castCoefficients_take,take_eq_truncate]
  rfl

theorem retain_denotation (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)] (width : Nat) (values : List Int) :
    denote p (retain csharp p width values)=truncate width (denote p values) := by
  cases csharp
  · exact (congrArg fromCoefficients (cast_reduceIntegerCoefficients p (values.take width))).trans (take_denotation p values width)
  · change denote p (paddedTake width (normalizeFieldArray p values))=_
    rw [padded_denotation]
    exact congrArg (truncate width) (normalizeFieldArray_polynomial p values)

theorem correction_denotation (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)] (a inverse : List Int) (width : Nat) :
    denote p (correction csharp p a inverse width)=truncate width (2-truncate width (denote p a*denote p inverse)) := by
  have primitive := cells_truncate p width
    (fun index => (if index=0 then 2 else 0)-cell (product csharp p (a.take width) inverse) index)
    (2-denote p (product csharp p (a.take width) inverse)) (by
      intro index _
      rw [Polynomial.coeff_sub,coefficient_cell]
      rw [Int.cast_sub]
      change _ = (C (2:ZMod p)).coeff index-_
      by_cases zero : index=0
      · subst index; simp
      · rw [Polynomial.coeff_C]
        simp only [zero,↓reduceIte,Int.cast_zero,zero_sub])
  change denote p (correction csharp p a inverse width)=_ at primitive
  rw [primitive,product_denotation,take_denotation]
  calc
    truncate width (2-truncate width (denote p a)*denote p inverse) =
        truncate width (2-truncate width (truncate width (denote p a)*denote p inverse)) :=
      (truncate_sub_right width 2 _).symm
    _ = _ := by rw [truncate_left_factor]

theorem step_denotation (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)] (a inverse : List Int) (width : Nat) :
    denote p (step csharp p a inverse width)=sourceUpdate (denote p a) (denote p inverse) width := by
  unfold step
  rw [retain_denotation]
  have productMeaning := SchoofKaratsubaSource.cast_run_polynomial p inverse (correction csharp p a inverse width)
  change denote p (SchoofKaratsubaSource.run inverse (correction csharp p a inverse width))=
    denote p inverse*denote p (correction csharp p a inverse width) at productMeaning
  rw [productMeaning,correction_denotation]
  unfold sourceUpdate
  rw [_root_.mul_comm (denote p inverse),truncate_left_factor,_root_.mul_comm _ (denote p inverse)]

theorem correction_policies_agree (p : Nat) [Fact (Nat.Prime p)] (a inverse : List Int) (width : Nat) :
    correction false p a inverse width=correction true p a inverse width := by
  have positive := (Fact.out : Nat.Prime p).pos
  apply fixed_width_unique p positive
  · rw [correction_length,correction_length]
  · exact correction_canonical false p positive a inverse width
  · exact correction_canonical true p positive a inverse width
  · rw [correction_denotation,correction_denotation]

theorem step_policies_agree (p : Nat) [Fact (Nat.Prime p)] (a inverse : List Int) (width : Nat)
    (positive : 0 < inverse.length) (widthPositive : 0<width) :
    step false p a inverse width=step true p a inverse width := by
  have fieldPositive := (Fact.out : Nat.Prime p).pos
  apply fixed_width_unique p fieldPositive
  · rw [step_length false p a inverse width positive widthPositive,step_length true p a inverse width positive widthPositive]
  · exact step_canonical false p fieldPositive a inverse width
  · exact step_canonical true p fieldPositive a inverse width
  · rw [step_denotation,step_denotation]

theorem step_precision (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)] (a inverse : List Int) (width : Nat)
    (fits : width ≤ 2*inverse.length)
    (correct : (X : Polynomial (ZMod p))^inverse.length ∣ 1-denote p a*denote p inverse) :
    (X : Polynomial (ZMod p))^width ∣ 1-denote p a*denote p (step csharp p a inverse width) := by
  rw [step_denotation]
  exact sourceUpdate_precision_at_most_double (denote p a) (denote p inverse) inverse.length width fits correct

end Cryptopals.SchoofNewtonCanonicalStep
