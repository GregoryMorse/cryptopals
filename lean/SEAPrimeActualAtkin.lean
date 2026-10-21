import SEAPrimeActualTrace
import SEAPrimeFrobeniusBasisMatrix
import SEAAtkinFiberToTrace

set_option autoImplicit false

/-! The arbitrary-prime Atkin candidate handoff. The matrix trace and
determinant are derived from actual geometric Frobenius, rather than supplied
as abstract candidate labels. The finite-characteristic eta norm, its
one-step Frobenius law, and representation of Frobenius in the chosen
torsion coordinates remain visible hypotheses. -/
namespace Cryptopals.SEAPrimeActualAtkin

open WeierstrassCurve WeierstrassCurve.Affine Polynomial
open scoped Matrix

theorem checked_eta_retains_curve_trace
    (p ell : Nat) [Fact (Nat.Prime p)] [Fact (Nat.Prime ell)] [NeZero ell]
    (K : Type*) [Field K] [Algebra (ZMod p) K]
    [DecidableEq K] [IsSepClosed K]
    (W : WeierstrassCurve.Affine (ZMod p)) [W.IsElliptic]
    (hEll : (ell : K) ≠ 0)
    (coordinates : AddSubgroup.torsionBy
      ((W⁄K).toAffine.Point) (ell : ℤ) ≃ₗ[ZMod ell]
        (Fin 2 → ZMod ell))
    (a b c d : ZMod ell)
    (represents : ∀ point,
      coordinates
        ((TauCeti.Isogeny.Hom.ofIsogeny
          (TauCeti.Isogeny.baseChangeFrobenius K W)).torsionLinearMap ell
            point) =
              SEAAtkinCompanion.matrix a b c d *ᵥ coordinates point)
    (fiber : (ZMod p)[X]) (direction : Option (ZMod ell))
    (order : Nat) (orderGreaterOne : 1 < order)
    (observed : (X^(Nat.card (ZMod p))^order) % fiber = X % fiber)
    (proper : ∀ q : Nat, Nat.Prime q → q ∣ order →
      IsUnit (EuclideanDomain.gcd fiber
        (X^(Nat.card (ZMod p))^(order/q)-X)))
    (ellGreaterTwo : 2 < ell)
    (etaValue : Option (ZMod ell) → K)
    (squarefreeCheck : EuclideanDomain.gcd fiber (derivative fiber) = 1)
    (norm : fiber.map (algebraMap (ZMod p) K) =
      ∏ s : Option (ZMod ell), (X - C (etaValue s)))
    (frobeniusStep : ∀ s : Option (ZMod ell),
      etaValue (SEAAtkinProjectiveCoordinate.powerImage a b c d 1 s) =
        (etaValue s) ^ Nat.card (ZMod p)) :
    (W.frobeniusTrace : ZMod ell) ∈
      SEAAtkinCandidateScan.candidates ell
        (Nat.card (ZMod p) : ZMod ell) order := by
  obtain ⟨trace, determinant⟩ :=
    SEAPrimeActualTrace.actual_atkin_entries_trace_and_determinant
      W ell hEll coordinates a b c d represents
  have fieldSizeNonzero :=
    SEAPrimeFrobeniusBasisMatrix.prime_field_card_nonzero
      p ell K hEll
  have accepted := SEAAtkinFiberToTrace.checked_eta_retains_actual_trace
    p ell K fiber a b c d direction order orderGreaterOne
    observed proper (determinant ▸ fieldSizeNonzero)
    ellGreaterTwo etaValue squarefreeCheck norm frobeniusStep
  simpa only [trace, determinant] using accepted

/-- In a chosen torsion basis the matrix is constructed from actual
Frobenius. No separate four-entry representation certificate is needed. -/
theorem checked_eta_retains_curve_trace_of_basis
    (p ell : Nat) [Fact (Nat.Prime p)] [Fact (Nat.Prime ell)] [NeZero ell]
    (K : Type*) [Field K] [Algebra (ZMod p) K]
    [DecidableEq K] [IsSepClosed K]
    (W : WeierstrassCurve.Affine (ZMod p)) [W.IsElliptic]
    (hEll : (ell : K) ≠ 0)
    (coordinates : AddSubgroup.torsionBy
      ((W⁄K).toAffine.Point) (ell : ℤ) ≃ₗ[ZMod ell]
        (Fin 2 → ZMod ell))
    (fiber : (ZMod p)[X]) (direction : Option (ZMod ell))
    (order : Nat) (orderGreaterOne : 1 < order)
    (observed : (X^(Nat.card (ZMod p))^order) % fiber = X % fiber)
    (proper : ∀ q : Nat, Nat.Prime q → q ∣ order →
      IsUnit (EuclideanDomain.gcd fiber
        (X^(Nat.card (ZMod p))^(order/q)-X)))
    (ellGreaterTwo : 2 < ell)
    (etaValue : Option (ZMod ell) → K)
    (squarefreeCheck : EuclideanDomain.gcd fiber (derivative fiber) = 1)
    (norm : fiber.map (algebraMap (ZMod p) K) =
      ∏ s : Option (ZMod ell), (X - C (etaValue s)))
    (frobeniusStep : ∀ s : Option (ZMod ell),
      etaValue
        (SEAPrimeFrobeniusBasisMatrix.matrixProjectiveStep ell
          (SEAPrimeFrobeniusBasisMatrix.actualMatrix W ell coordinates) s) =
        (etaValue s) ^ Nat.card (ZMod p)) :
    (W.frobeniusTrace : ZMod ell) ∈
      SEAAtkinCandidateScan.candidates ell
        (Nat.card (ZMod p) : ZMod ell) order := by
  let M := SEAPrimeFrobeniusBasisMatrix.actualMatrix W ell coordinates
  let a := M 0 0
  let b := M 0 1
  let c := M 1 0
  let d := M 1 1
  have represents : ∀ point,
      coordinates
        ((TauCeti.Isogeny.Hom.ofIsogeny
          (TauCeti.Isogeny.baseChangeFrobenius K W)).torsionLinearMap ell
            point) =
              SEAAtkinCompanion.matrix a b c d *ᵥ coordinates point := by
    intro point
    rw [SEAPrimeFrobeniusBasisMatrix.matrix_eq_entries]
    exact SEAPrimeFrobeniusBasisMatrix.actualMatrix_represents
      W ell coordinates point
  have step : ∀ s : Option (ZMod ell),
      etaValue (SEAAtkinProjectiveCoordinate.powerImage a b c d 1 s) =
        (etaValue s) ^ Nat.card (ZMod p) := by
    simpa [SEAPrimeFrobeniusBasisMatrix.matrixProjectiveStep,
      a, b, c, d, M] using frobeniusStep
  exact checked_eta_retains_curve_trace p ell K W hEll coordinates
    a b c d represents fiber direction order orderGreaterOne observed proper
    ellGreaterTwo etaValue squarefreeCheck norm step

/-- The geometric route supplies distinct kernel eta values directly, so
the independent polynomial-gcd check is unnecessary for trace inclusion. -/
theorem checked_injective_eta_retains_curve_trace_of_basis
    (p ell : Nat) [Fact (Nat.Prime p)] [Fact (Nat.Prime ell)] [NeZero ell]
    (K : Type*) [Field K] [Algebra (ZMod p) K]
    [DecidableEq K] [IsSepClosed K]
    (W : WeierstrassCurve.Affine (ZMod p)) [W.IsElliptic]
    (hEll : (ell : K) ≠ 0)
    (coordinates : AddSubgroup.torsionBy
      ((W⁄K).toAffine.Point) (ell : ℕ) ≃ₗ[ZMod ell]
        (Fin 2 → ZMod ell))
    (fiber : (ZMod p)[X]) (direction : Option (ZMod ell))
    (order : Nat) (orderGreaterOne : 1 < order)
    (observed : (X^(Nat.card (ZMod p))^order) % fiber = X % fiber)
    (proper : ∀ q : Nat, Nat.Prime q → q ∣ order →
      IsUnit (EuclideanDomain.gcd fiber
        (X^(Nat.card (ZMod p))^(order/q)-X)))
    (ellGreaterTwo : 2 < ell)
    (etaValue : Option (ZMod ell) → K)
    (etaInjective : Function.Injective etaValue)
    (norm : fiber.map (algebraMap (ZMod p) K) =
      ∏ s : Option (ZMod ell), (X - C (etaValue s)))
    (frobeniusStep : ∀ s : Option (ZMod ell),
      etaValue
        (SEAPrimeFrobeniusBasisMatrix.matrixProjectiveStep ell
          (SEAPrimeFrobeniusBasisMatrix.actualMatrix W ell coordinates) s) =
        (etaValue s) ^ Nat.card (ZMod p)) :
    (W.frobeniusTrace : ZMod ell) ∈
      SEAAtkinCandidateScan.candidates ell
        (Nat.card (ZMod p) : ZMod ell) order := by
  let M := SEAPrimeFrobeniusBasisMatrix.actualMatrix W ell coordinates
  let a := M 0 0
  let b := M 0 1
  let c := M 1 0
  let d := M 1 1
  have represents : ∀ point,
      coordinates
        ((TauCeti.Isogeny.Hom.ofIsogeny
          (TauCeti.Isogeny.baseChangeFrobenius K W)).torsionLinearMap ell
            point) =
              SEAAtkinCompanion.matrix a b c d *ᵥ coordinates point := by
    intro point
    rw [SEAPrimeFrobeniusBasisMatrix.matrix_eq_entries]
    exact SEAPrimeFrobeniusBasisMatrix.actualMatrix_represents
      W ell coordinates point
  obtain ⟨trace, determinant⟩ :=
    SEAPrimeActualTrace.actual_atkin_entries_trace_and_determinant
      W ell hEll coordinates a b c d represents
  have fieldSizeNonzero :=
    SEAPrimeFrobeniusBasisMatrix.prime_field_card_nonzero p ell K hEll
  have step : ∀ s : Option (ZMod ell),
      etaValue (SEAAtkinProjectiveCoordinate.powerImage a b c d 1 s) =
        (etaValue s) ^ Nat.card (ZMod p) := by
    simpa [SEAPrimeFrobeniusBasisMatrix.matrixProjectiveStep,
      a, b, c, d, M] using frobeniusStep
  have accepted := SEAAtkinFiberToTrace.checked_injective_eta_retains_actual_trace
    p ell K fiber a b c d direction order orderGreaterOne
    observed proper (determinant ▸ fieldSizeNonzero)
    ellGreaterTwo etaValue etaInjective norm step
  simpa only [trace, determinant] using accepted

end Cryptopals.SEAPrimeActualAtkin
