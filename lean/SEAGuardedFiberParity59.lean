import SEAActualEtaSourceAtkin59
import SEAQuotientNormDomain59
import NormalizedFactorCycleCount

set_option autoImplicit false
set_option maxHeartbeats 2400000

/-! Schoof Proposition 6.3 for the actual fully guarded eta fiber.
The root correspondence, Frobenius action, determinant, separability and
complete factorization are derived from the accepted source construction. -/
namespace Cryptopals.SEAGuardedFiberParity59

open Polynomial UniqueFactorizationMonoid
open SEAEtaLocalizedNorm59 SEACompiledSourceCurve59 SEACompiledKernelProduct59
open SEACyclicKernelFrobenius59 SEAComputedSubgroupFrobenius59 SEAActualFiberLabels59
open SEAActualEtaFrobenius59 SEAPrimeFrobeniusBasisMatrix
open NormalizedFactorCycleCount ProjectiveMatrixAction

variable (p : Nat) [Fact (Nat.Prime p)] [DecidableEq (Ω p)]

theorem actual_fiber_factor_parity (ell terms : Nat) [NeZero ell] [Fact (Nat.Prime ell)]
    (large : 2 < ell) (f : Coefficients ell →+* ZMod p) (j : ZMod p)
    (nonzero : (Polynomial.eval₂RingHom ((algebraMap (ZMod p) (Ω p)).comp f)
      (algebraMap (ZMod p) (Ω p) j)) (denominatorNorm ell terms) ≠ 0) :
    (-1 : Int) ^ (normalizedFactors (SEAEtaUniversalNewton59.fiber ell terms j)).card =
      legendreSym ell (p : Int) := by
  classical
  let fiber := SEAEtaUniversalNewton59.fiber ell terms j
  let fOmega := (algebraMap (ZMod p) (Ω p)).comp f
  have elliptic := base_curve_is_elliptic p ell terms large fOmega j nonzero
  let := elliptic
  have ellNZ : (ell : Ω p) ≠ 0 :=
    mapped_small_integer_nonzero ell fOmega ell (NeZero.pos ell) (by omega)
  let coordinates := SEAPrimeChosenTorsionBasis.chosenCoordinates
    (K := Ω p) (canonicalCurve p j) ell ellNZ
  obtain ⟨eta, injective, norm, step⟩ :=
    actual_eta_norm_and_frobenius p ell terms large f j nonzero coordinates
  have monic : fiber.Monic := (SEASplitFiber59.fiber_monic_degree ell terms f j).1
  have separable : fiber.Separable := by
    apply (separable_map (algebraMap (ZMod p) (Ω p))).mp
    rw [norm]
    exact separable_prod_X_sub_C_iff.mpr injective
  let := (fiber.rootSet_finite (Ω p)).fintype
  obtain ⟨e, meaning⟩ := norm_root_equivalence fiber monic eta injective norm
  let M := actualMatrix (canonicalCurve p j) ell coordinates
  have determinant := (actualMatrix_trace_det (canonicalCurve p j) ell ellNZ coordinates).2
  have detNonzero : M.det ≠ 0 := by
    rw [determinant]
    exact prime_field_card_nonzero p ell (Ω p) ellNZ
  let g := Matrix.GeneralLinearGroup.mkOfDetNeZero M detNonzero
  have gMatrix : (g : Matrix (Fin 2) (Fin 2) (ZMod ell)) = M := by
    simp [g, Matrix.GeneralLinearGroup.mkOfDetNeZero]
  have action (s : Option (ZMod ell)) :
      permutationHom g s = matrixProjectiveStep ell M s := by
    simpa only [pow_one, gMatrix, matrixProjectiveStep] using source_power_image g 1 s
  have stepGL (s : Option (ZMod ell)) :
      eta (permutationHom g s) = (eta s) ^ Nat.card (ZMod p) := by
    rw [action]
    exact step s
  have compatible (x : fiber.rootSet (Ω p)) :
      e (FrobeniusFactorCount.rootPermutation fiber x) = permutationHom g (e x) := by
    apply injective
    calc
      eta (e (FrobeniusFactorCount.rootPermutation fiber x)) =
          (FrobeniusFactorCount.rootPermutation fiber x).val := meaning _
      _ = x.val ^ Nat.card (ZMod p) := FrobeniusFactorCount.rootPermutation_apply fiber x
      _ = (eta (e x)) ^ Nat.card (ZMod p) := by rw [meaning]
      _ = eta (permutationHom g (e x)) := (stepGL (e x)).symm
  have parity := ProjectiveCycleParity.equivariant_cycle_legendre ell large
    (FrobeniusFactorCount.rootPermutation (K := Ω p) fiber) g e compatible
  have counted := normalized_factor_count (K := Ω p) fiber monic separable
  rw [← counted] at parity
  have gDet : (g : Matrix (Fin 2) (Fin 2) (ZMod ell)).det = (p : ZMod ell) := by
    rw [gMatrix]
    simpa only [Nat.card_eq_fintype_card, ZMod.card] using determinant
  simpa only [legendreSym, Int.cast_natCast, ZMod.natCast_zmod_val, gDet] using parity

theorem unit_checked_fiber_factor_parity (ell terms : Nat)
    [NeZero ell] [Fact (Nat.Prime ell)] (large : 2 < ell) (admissible : ell+1 < p)
    (j : ZMod p) (result : AdjoinRoot (SEAEtaUniversalNewton59.fiber ell terms j))
    (checked : SEAUnitCheckedExpression59.checkedValue
      (SEAQuotientDomain59.quotientMap (primeSpecialization p ell admissible)
        (SEAEtaUniversalNewton59.fiber ell terms j) j)
      (SEACompiledCanonicalKernel59.branchWitness ell terms) = some result) :
    (-1 : Int) ^ (normalizedFactors (SEAEtaUniversalNewton59.fiber ell terms j)).card =
      legendreSym ell (p : Int) := by
  have nonzero := SEAQuotientNormDomain59.quotient_branch_establishes_norm_domain
    ell terms large (primeSpecialization p ell admissible) (algebraMap (ZMod p) (Ω p))
    j result checked
  have lifted := (SEAActualEtaSourceAtkin59.denominator_norm_embedding_nonzero_iff
    ell terms (primeSpecialization p ell admissible) (algebraMap (ZMod p) (Ω p)) j).mpr nonzero
  exact actual_fiber_factor_parity p ell terms large (primeSpecialization p ell admissible) j lifted

end Cryptopals.SEAGuardedFiberParity59
