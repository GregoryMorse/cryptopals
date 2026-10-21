import SEAEtaFiniteNewtonLoop

set_option autoImplicit false

/-! Assemble the complete low-first eta relation after specializing its
second variable at `j`. This lifts the proved finite Newton/extraction
cell parity from individual rows to the polynomial fiber consumed by SEA.
It does not assert the finite-field isogeny interpretation of that fiber. -/
namespace Cryptopals.SEAEtaRelationSpecialization

open Polynomial
open SEAEtaFiniteNewtonLoop SEAEtaWeightedNewtonSpecialization SEAEtaPhase

noncomputable def assembledFiber {R : Type*} [CommSemiring R]
    (degree : Nat) (width : Nat → Nat) (row : Nat → Nat → R)
    (j : R) : R[X] :=
  ∑ i ∈ Finset.range (degree + 1),
    monomial (degree - i)
      (∑ n ∈ Finset.range (width i), row i n * j ^ n)

theorem assembled_fiber_cast (p degree : Nat)
    (width : Nat → Nat) (integerRow : Nat → Nat → Int)
    (fieldRow : Nat → Nat → ZMod p) (j : Int)
    (rowCast : ∀ i ≤ degree, ∀ n, (integerRow i n : ZMod p) = fieldRow i n) :
    (assembledFiber degree width integerRow j).map
      (Int.castRingHom (ZMod p)) =
        assembledFiber degree width fieldRow (j : ZMod p) := by
  unfold assembledFiber
  rw [Polynomial.map_sum]
  apply Finset.sum_congr rfl
  intro i member
  rw [Polynomial.map_monomial]
  congr 1
  rw [map_sum]
  apply Finset.sum_congr rfl
  intro n _
  simp only [map_mul, map_pow]
  change (integerRow i n : ZMod p) * (j : ZMod p) ^ n =
    fieldRow i n * (j : ZMod p) ^ n
  rw [rowCast i (by have := Finset.mem_range.mp member; omega) n]

noncomputable def width (ell i : Nat) : Nat :=
  i * SEAEtaParameters.sourceV ell / ell + 1

theorem width_eq (ell i : Nat) :
    width ell i = i * SEAEtaParameters.sourceV ell / ell + 1 := rfl

noncomputable def integerRow (ell : Nat)
    (coeff : Nat → Nat → Int) (i n : Nat) : Int :=
  if n ≤ i * SEAEtaParameters.sourceV ell / ell then
    SEAEtaJExtraction.extractedPrefix
      (SEAEtaJUnit.jUnitCoefficient (R := Int)) (coeff i)
      (i * SEAEtaParameters.sourceV ell / ell) (width ell i)
      (i * SEAEtaParameters.sourceV ell / ell - n)
  else 0

theorem integerRow_eq_extract (ell : Nat)
    (coeff : Nat → Nat → Int) (i n : Nat)
    (inside : n ≤ i * SEAEtaParameters.sourceV ell / ell) :
    integerRow ell coeff i n =
      SEAEtaJExtraction.extractedPrefix
        (SEAEtaJUnit.jUnitCoefficient (R := Int)) (coeff i)
        (i * SEAEtaParameters.sourceV ell / ell)
        (i * SEAEtaParameters.sourceV ell / ell + 1)
        (i * SEAEtaParameters.sourceV ell / ell - n) := by
  simp [integerRow, inside, width]

theorem integerRow_outside (ell : Nat)
    (coeff : Nat → Nat → Int) (i n : Nat)
    (outside : i * SEAEtaParameters.sourceV ell / ell < n) :
    integerRow ell coeff i n = 0 := by
  simp [integerRow, Nat.not_le.mpr outside]

noncomputable def fieldRow (p ell verificationTerms : Nat)
    [Fact (Nat.Prime p)]
    (i n : Nat) : ZMod p :=
  if n ≤ i * SEAEtaParameters.sourceV ell / ell then
    SEAEtaJExtraction.extractedPrefix
      (SEAEtaJUnit.jUnitCoefficient (R := ZMod p))
      (recover
        (fun a b => SEAEtaFiniteHostLoop.finiteTargetCell
          (R := ZMod p) ell (SEAEtaParameters.sourceS ell)
          (SEAEtaParameters.sourceV ell) a
          (SEAEtaParameters.sourceV ell + 2 + verificationTerms) b)
        (fun a => a * SEAEtaParameters.sourceV ell / ell) i)
      (i * SEAEtaParameters.sourceV ell / ell) (width ell i)
      (i * SEAEtaParameters.sourceV ell / ell - n)
  else 0

/-- If the source integer Newton divisions accepted, the complete fiber
obtained by evaluating the source's integer relation at `j` reduces to the
independently computed finite-field fiber, coefficient by coefficient. -/
theorem checked_relation_specializes
    (p ell verificationTerms : Nat)
    [Fact (Nat.Prime p)] [Fact (Nat.Prime ell)]
    (guard : max 7 ell < p)
    (coeff : Nat → Nat → Int)
    (base : ∀ k < SEAEtaParameters.sourceV ell + 2 + verificationTerms,
      coeff 0 k = if k = 0 then 1 else 0)
    (accepted : ∀ a k, 0 < a → a ≤ ell + 1 →
      k < SEAEtaParameters.sourceV ell + 2 + verificationTerms →
      checkedDivide
        (-(hostNewtonTotal ell (SEAEtaParameters.sourceV ell) a
          (SEAEtaParameters.sourceV ell + 2 + verificationTerms) k
          (fun b c => SEAEtaFiniteHostLoop.finiteTargetCell
            (R := Int) ell (SEAEtaParameters.sourceS ell)
            (SEAEtaParameters.sourceV ell) b
            (SEAEtaParameters.sourceV ell + 2 + verificationTerms) c)
          coeff)) a = some (coeff a k))
    (j : Int) :
    (assembledFiber (ell + 1) (width ell) (integerRow ell coeff) j).map
      (Int.castRingHom (ZMod p)) =
        assembledFiber (ell + 1) (width ell)
          (fieldRow p ell verificationTerms) (j : ZMod p) := by
  apply assembled_fiber_cast
  intro i stage n
  by_cases inside : n ≤ i * SEAEtaParameters.sourceV ell / ell
  · simpa [integerRow, fieldRow, inside, width] using
      (source_eta_relation_row_of_finite_host p ell verificationTerms i
        (i * SEAEtaParameters.sourceV ell / ell - n)
        guard coeff base accepted stage)
  · simp [integerRow, fieldRow, inside]

end Cryptopals.SEAEtaRelationSpecialization
