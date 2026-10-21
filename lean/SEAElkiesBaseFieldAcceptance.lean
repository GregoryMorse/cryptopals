import SEAElkiesDivisionAcceptance
import SEAElkiesVisitedKernelBaseChange
import SEAElkiesLinearKernelBaseChange
import SEAElkiesIncrementalKernelBaseChange

set_option autoImplicit false

/-! Accept a base-field Elkies factor from base-field quotient receipts
covering every curve point over its roots in an algebraic closure. -/
namespace Cryptopals.SEAElkiesBaseFieldAcceptance

open Polynomial QuadraticTwistCount WeierstrassCurve.Affine
open SEAElkiesCyclicKernel SEAElkiesDivisionAcceptance
open SEAElkiesVisitedKernelBaseChange SEAElkiesQuotientKernelCheck
open SEAElkiesLinearBaseChange SEAElkiesLinearKernelBaseChange
open SEAElkiesIncrementalBaseChange SEAElkiesIncrementalKernelBaseChange
open SEAElkiesProjectiveBaseChange
open SchoofPairProjective
open SchoofTorsionRing (cubic fromCoefficients zero)

def IncrementalVisits
    {F E : Type*} [Field F] [Field E] [DecidableEq F]
    (hom : F →+* E) (a b : F) (lowerDescending : List F)
    (d : Nat) (x y : E) : Prop :=
  ∀ i : Fin d, ∃ psi : F[X], psi.eval₂ hom x = 0 ∧
    ((VisitedIncremental psi (cubic a b) a qaffineBase i.val ∧
      (let point := qincrement psi (cubic a b) a qaffineBase i.val;
       (quotientKernelAt psi (cubic a b) point.x point.z
         1 lowerDescending).2 = zero)) ∨
     (∃ yRoot : F[X], y = yRoot.eval₂ hom x ∧
       VisitedIncremental psi (cubic a b) a (qlinearBase yRoot) i.val ∧
       (let point := qincrement psi (cubic a b) a
           (qlinearBase yRoot) i.val;
        (quotientKernelAt psi (cubic a b) point.x point.z
          1 lowerDescending).2 = zero)))

theorem accepted_base_field_witnesses_identify_cyclic_kernel
    {F : Type*} {E : Type} [Field F] [Field E]
    [DecidableEq F] [DecidableEq E] [IsAlgClosed E]
    (hom : F →+* E) (a b : F)
    [(shortCurve (hom a) (hom b)).IsElliptic]
    (twoNonzero : (2 : E) ≠ 0)
    (d : Nat) (positive : 0 < d) (prime : Nat.Prime (2 * d + 1))
    (kernel : F[X]) (monic : kernel.Monic)
    (degree : kernel.natDegree = d)
    (lowerDescending : List F)
    (encoding : fromCoefficients (lowerDescending.reverse ++ [1]) = kernel)
    (divides : kernel ∣
      (SchoofTorsionRing.shortCurve a b).preΨ
        ((2 * d + 1 : Nat) : Int))
    (visits : ∀ x y : E,
      (shortCurve (hom a) (hom b)).Nonsingular x y →
      (kernel.map hom).eval x = 0 →
      IncrementalVisits hom a b lowerDescending d x y) :
    ∃ P : (shortCurve (hom a) (hom b)).Point,
      addOrderOf P = 2 * d + 1 ∧
        kernel.map hom = cyclicKernel Point.xCoord P d := by
  have mappedMonic : (kernel.map hom).Monic := monic.map hom
  have mappedDegree : (kernel.map hom).natDegree = d := by
    rw [Polynomial.natDegree_map_eq_of_injective hom.injective, degree]
  have curveMap : (SchoofTorsionRing.shortCurve a b).map hom =
      SchoofTorsionRing.shortCurve (hom a) (hom b) := by
    ext <;> simp [SchoofTorsionRing.shortCurve]
  have polynomialMap :
      ((SchoofTorsionRing.shortCurve a b).preΨ
        ((2 * d + 1 : Nat) : Int)).map hom =
      (SchoofTorsionRing.shortCurve (hom a) (hom b)).preΨ
        ((2 * d + 1 : Nat) : Int) := by
    rw [← WeierstrassCurve.map_preΨ, curveMap]
  have mappedDivides : kernel.map hom ∣
      (SchoofTorsionRing.shortCurve (hom a) (hom b)).preΨ
        ((2 * d + 1 : Nat) : Int) := by
    rw [← polynomialMap]
    exact (Polynomial.map_dvd_map hom hom.injective monic).mpr divides
  apply checked_factor_from_division_and_closure
    (hom a) (hom b) d positive prime (kernel.map hom)
      mappedMonic mappedDegree mappedDivides
  intro P nonzero root i
  cases P with
  | zero => exact (nonzero rfl).elim
  | some x y onCurve =>
      have kernelRoot : (kernel.map hom).eval x = 0 := by
        simpa only [Point.xCoord_some] using root
      obtain ⟨psi, componentRoot, receipt⟩ :=
        visits x y onCurve kernelRoot i
      have killed : (2 * d + 1) •
          (Point.some x y onCurve : (shortCurve (hom a) (hom b)).Point) = 0 :=
        annihilation_of_division_factor (hom a) (hom b)
          (2 * d + 1) (by omega) (kernel.map hom) mappedDivides
          (Point.some x y onCurve) nonzero kernelRoot
      have order : addOrderOf
          (Point.some x y onCurve : (shortCurve (hom a) (hom b)).Point) =
          2 * d + 1 :=
        SchoofTraceCRT.prime_torsion_exact_order (2 * d + 1) prime
          (Point.some x y onCurve) nonzero killed
      have multipleNonzero : (i.val + 1) •
          (Point.some x y onCurve : (shortCurve (hom a) (hom b)).Point) ≠ 0 := by
        simpa only [halfPoint] using
          (half_point_nonzero (Point.some x y onCurve) d order i)
      have curveEquation : y * y = (cubic a b).eval₂ hom x := by
        have h := onCurve.1
        rw [(shortCurve (hom a) (hom b)).equation_iff] at h
        simpa [shortCurve, cubic, pow_two] using h
      have observed :
          (fromCoefficients (lowerDescending.reverse ++ [1]) : F[X]).eval₂ hom
            (Point.xCoord ((i.val + 1) • Point.some x y onCurve)) = 0 := by
        rcases receipt with ⟨checked, vanishes⟩ |
            ⟨yRoot, signed, checked, vanishes⟩
        · have baseMeaning :
              fieldSpecializeHom hom x y (qaffineBase (K := F)) =
                (SchoofProjectiveScale.affineCertified
                  (hom a) (hom b) x y onCurve).raw := by
            simp [fieldSpecializeHom_qaffineBase,
              SchoofProjectiveScale.affineCertified]
          exact visited_incremental_kernel_root hom psi a b x y
            twoNonzero componentRoot curveEquation onCurve qaffineBase
            baseMeaning i.val checked lowerDescending
            multipleNonzero vanishes
        · have baseMeaning :
              fieldSpecializeHom hom x y (qlinearBase yRoot) =
                (SchoofProjectiveScale.affineCertified
                  (hom a) (hom b) x y onCurve).raw := by
            have base := fieldSpecializeHom_qlinearBase hom x yRoot
            rw [← signed] at base
            simpa [SchoofProjectiveScale.affineCertified] using base
          exact visited_incremental_kernel_root hom psi a b x y
            twoNonzero componentRoot curveEquation onCurve (qlinearBase yRoot)
            baseMeaning i.val checked lowerDescending
            multipleNonzero vanishes
      rw [encoding] at observed
      simpa only [Polynomial.eval_map, halfPoint, Point.xCoord_some]
        using observed

end Cryptopals.SEAElkiesBaseFieldAcceptance
