import SEASignedKernelNormalForm59
import SEAQuotientZeroReflection59
import SEAElkiesSelectedRoot

set_option autoImplicit false
set_option maxHeartbeats 1200000

/-! Completeness of the literal kernel guard at a reached increment.
Successful prior additions, not a successful leaf, justify specialization.
Cyclic subgroup closure then forces the reduced source pair to be zero. -/
namespace Cryptopals.SEAVisitedKernelZero59

open Polynomial SchoofPairProjective SchoofSplitTermination
open SchoofTorsionRing (Pair cubic fromCoefficients zero)
open SchoofComponentInvariant SEAElkiesLeafTranscript
open SEAElkiesIncrementalBaseChange SEAElkiesProjectiveBaseChange
open SEAElkiesLinearBaseChange SEAElkiesKernelBaseChange
open SEAElkiesQuotientKernelCheck SEAElkiesHomogeneousHorner
open SEAElkiesCyclicKernel QuadraticTwistCount WeierstrassCurve.Affine

variable {F E : Type} [Field F] [Field E] [DecidableEq F] [DecidableEq E]

theorem visited_incremental_kernel_evaluates_zero
    (hom : F →+* E) (psi : F[X]) (a b : F) (x y : E)
    [(shortCurve (hom a) (hom b)).IsElliptic]
    (twoNZ : (2 : E) ≠ 0) (root : psi.eval₂ hom x = 0)
    (curveEquation : y*y = (cubic a b).eval₂ hom x)
    (onCurve : (shortCurve (hom a) (hom b)).Nonsingular x y)
    (base : RawPoint (K := F))
    (baseMeaning : fieldSpecializeHom hom x y base =
      (SchoofProjectiveScale.affineCertified (hom a) (hom b) x y onCurve).raw)
    (steps : Nat) (visited : VisitedIncremental psi (cubic a b) a base steps)
    (lower : List F) (kernel : F[X])
    (encoding : fromCoefficients (lower.reverse ++ [1]) = kernel)
    (nonzero : (steps+1) • Point.some x y onCurve ≠ 0)
    (kernelRoot : kernel.eval₂ hom (Point.xCoord ((steps+1) • Point.some x y onCurve)) = 0) :
    evaluateAtHom hom x y
      (quotientKernelAt psi (cubic a b)
        (qincrement psi (cubic a b) a base steps).x
        (qincrement psi (cubic a b) a base steps).z 1 lower).2 = 0 := by
  let point := qincrement psi (cubic a b) a base steps
  let certifiedBase := SchoofProjectiveScale.affineCertified (hom a) (hom b) x y onCurve
  let result := certifiedIncrement (hom a) (hom b) twoNZ certifiedBase steps
  have rawEq : fieldSpecializeHom hom x y point = result.raw :=
    fieldSpecializeHom_qincrement_visited hom psi (cubic a b) a b x y twoNZ
      root curveEquation base certifiedBase baseMeaning steps visited
  have decoded : SchoofProjectiveScale.decoded result =
      (steps+1) • Point.some x y onCurve := by
    simpa only [result, certifiedBase, SchoofProjectiveScale.decoded_affineCertified] using
      decoded_certifiedIncrement (hom a) (hom b) twoNZ certifiedBase steps
  have finite : result.raw.z ≠ 0 := by
    intro zeroZ
    have zeroPoint : SchoofProjectiveScale.decoded result = 0 := by
      simp [SchoofProjectiveScale.decoded, SchoofProjectiveGroup.decode, zeroZ]
    exact nonzero (decoded.symm.trans zeroPoint)
  have abscissa : Point.xCoord ((steps+1) • Point.some x y onCurve) =
      result.raw.x / result.raw.z^2 := by
    rw [← decoded]
    simp [SchoofProjectiveScale.decoded, SchoofProjectiveGroup.decode, finite]
  have xEq : evaluateAtHom hom x y point.x = result.raw.x := congrArg SchoofProjective.Point.x rawEq
  have zEq : evaluateAtHom hom x y point.z = result.raw.z := congrArg SchoofProjective.Point.z rawEq
  have coordinate : evaluateAtHom hom x y point.x =
      Point.xCoord ((steps+1) • Point.some x y onCurve) * evaluateAtHom hom x y point.z^2 := by
    rw [xEq, zEq, abscissa]
    exact (div_mul_cancel₀ _ (pow_ne_zero _ finite)).symm
  have ordinaryZero : ordinaryHorner
      (Point.xCoord ((steps+1) • Point.some x y onCurve)) (hom 1) (lower.map hom) = 0 := by
    rw [← polynomial_from_descending_eval₂,
      polynomial_from_low_first_coefficients, encoding]
    exact kernelRoot
  have evaluated := congrArg Prod.snd (quotient_kernel_at_evaluate hom psi (cubic a b)
    x y root curveEquation point.x point.z 1 lower)
  have scaled := congrArg Prod.snd (projective_foldl_scaled (lower.map hom)
    (evaluateAtHom hom x y point.x) (evaluateAtHom hom x y point.z^2)
    (Point.xCoord ((steps+1) • Point.some x y onCurve)) 1 (hom 1) coordinate)
  dsimp only [Prod.snd] at evaluated scaled
  change evaluateAtHom hom x y (quotientKernelAt psi (cubic a b) point.x point.z 1 lower).2 = 0
  rw [evaluated]
  simpa only [projectiveHorner, one_mul, ordinaryZero, mul_zero] using scaled

theorem cyclic_kernel_guard_zero [IsAlgClosed E]
    (hom : F →+* E) (a b : F)
    [(shortCurve (hom a) (hom b)).IsElliptic]
    (twoNZ : (2 : E) ≠ 0) (d : Nat) (prime : Nat.Prime (2*d+1))
    (generator : (shortCurve (hom a) (hom b)).Point)
    (order : addOrderOf generator = 2*d+1)
    (kernel : F[X])
    (full : kernel.map hom = cyclicKernel Point.xCoord generator d)
    (component : RuntimeComponent F) (valid : Valid kernel (cubic a b) component)
    (separable : component.modulus.Separable)
    (inverse quotient : F[X]) (cubicCertificate : cubic a b*inverse=component.modulus*quotient+1)
    (steps : Nat) (bound : steps < d)
    (visited : VisitedIncremental component.modulus (cubic a b) a (componentBase component) steps)
    (lower : List F) (encoding : fromCoefficients (lower.reverse ++ [1]) = kernel) :
    (quotientKernelAt component.modulus (cubic a b)
      (qincrement component.modulus (cubic a b) a (componentBase component) steps).x
      (qincrement component.modulus (cubic a b) a (componentBase component) steps).z 1 lower).2 = zero := by
  let value := (quotientKernelAt component.modulus (cubic a b)
    (qincrement component.modulus (cubic a b) a (componentBase component) steps).x
    (qincrement component.modulus (cubic a b) a (componentBase component) steps).z 1 lower).2
  have reduced := SEASignedKernelNormalForm59.kernel_value_reduced component.modulus (cubic a b)
    valid.monic valid.positive
    (qincrement component.modulus (cubic a b) a (componentBase component) steps).x
    (qincrement component.modulus (cubic a b) a (componentBase component) steps).z lower
  apply SEAQuotientZeroReflection59.reduced_pair_zero hom (cubic a b) component value
    valid.monic valid.positive separable twoNZ inverse quotient cubicCertificate valid.sign
    (congrArg Pair.constant reduced) (congrArg Pair.timesY reduced)
  · intro r selected
    exact SEASignedKernelNormalForm59.signed_increment_kernel_constant component.modulus
      (cubic a b) a component r selected steps 1 lower
  · intro x y compatible
    have onCurve : (shortCurve (hom a) (hom b)).Nonsingular x y := by
      apply (shortCurve (hom a) (hom b)).equation_iff_nonsingular.mp
      rw [(shortCurve (hom a) (hom b)).equation_iff]
      simpa [shortCurve, cubic] using compatible.2.1
    let point : (shortCurve (hom a) (hom b)).Point := .some x y onCurve
    have nonzero : point ≠ 0 := by simp [point]
    have rootK : kernel.eval₂ hom (Point.xCoord point) = 0 :=
      original_root hom kernel (cubic a b) component valid x compatible.1
    have member : point ∈ AddSubgroup.zmultiples generator := by
      apply (cyclic_kernel_root_iff generator d order Point.xCoord Point.xCoord_neg
        (SEAElkiesKernelIdentification.abscissa_fibers (hom a) (hom b)) point nonzero).mp
      rw [← full, Polynomial.eval_map]
      exact rootK
    have pointOrder := SEAElkiesSelectedRoot.prime_order_subgroup_member
      (2*d+1) prime generator point order member nonzero
    have multipleNonzero := half_point_nonzero point d pointOrder (⟨steps,bound⟩ : Fin d)
    have multipleRoot : kernel.eval₂ hom (Point.xCoord ((steps+1) • point)) = 0 := by
      rw [← Polynomial.eval_map, full]
      apply (cyclic_kernel_root_iff generator d order Point.xCoord Point.xCoord_neg
        (SEAElkiesKernelIdentification.abscissa_fibers (hom a) (hom b)) _ multipleNonzero).mpr
      exact AddSubgroup.nsmul_mem _ member (steps+1)
    have baseMeaning : fieldSpecializeHom hom x y (componentBase component) =
        (SchoofProjectiveScale.affineCertified (hom a) (hom b) x y onCurve).raw := by
      cases selected : component.yRoot with
      | none => simp [componentBase, selected, fieldSpecializeHom_qaffineBase,
          SchoofProjectiveScale.affineCertified]
      | some r =>
        have signed : r.eval₂ hom x = y := by simpa only [selected] using compatible.2.2
        simp only [componentBase, selected]
        have base := fieldSpecializeHom_qlinearBase hom x r
        rw [signed] at base
        simpa only [SchoofProjectiveScale.affineCertified] using base
    exact visited_incremental_kernel_evaluates_zero hom component.modulus a b x y twoNZ
      compatible.1 (by simpa only [pow_two] using compatible.2.1) onCurve
      (componentBase component) baseMeaning steps visited lower kernel encoding
      multipleNonzero multipleRoot

end Cryptopals.SEAVisitedKernelZero59
