import SchoofPsi11RootWitness
import SchoofPsi11FirstPointMeaning
import SchoofPsi11PublishedRootLaw
import SchoofPsi3ProjectiveRoot

/-! The first Frobenius x coordinate is not the identity on every
    geometric Ψ₁₁ root. This supplies a non-scalar-action witness. -/
namespace Cryptopals.SchoofPsi11ScalarTenWitness

open Polynomial
open Cryptopals.SchoofTorsionRing
open Cryptopals.SchoofIntBridge

private abbrev field : ℕ := 233970423115425145524320034830162017933
private instance : Fact (Nat.Prime field) :=
  ⟨by simpa [field] using
    Cryptopals.PrattField.published_field_prime_literal⟩

private abbrev W : WeierstrassCurve (ZMod field) :=
  Cryptopals.SchoofTorsionRing.shortCurve
    (-95051 : ZMod field) (11279326 : ZMod field)

noncomputable def difference : Polynomial (ZMod field) :=
  fromCoefficients (castCoefficients field
    Cryptopals.SchoofPsi11ScanData.firstXPower) - X

theorem first_x_length :
    Cryptopals.SchoofPsi11ScanData.firstXPower.length = 60 := by decide

theorem difference_short : difference.natDegree < 60 := by
  have sourceShort :
      (fromCoefficients (castCoefficients field
        Cryptopals.SchoofPsi11ScanData.firstXPower)).natDegree < 60 := by
    simpa [castCoefficients_length, first_x_length] using
      fromCoefficients_natDegree_lt_length
        (castCoefficients field Cryptopals.SchoofPsi11ScanData.firstXPower)
        (by simp [castCoefficients_length, first_x_length])
  have xShort : (X : Polynomial (ZMod field)).natDegree < 60 := by simp
  exact (natDegree_sub_le _ _).trans_lt (max_lt sourceShort xShort)

theorem difference_nonzero : difference ≠ 0 := by
  intro zero
  have coeffZero := congrArg (fun p : Polynomial (ZMod field) => p.coeff 0)
    zero
  have coefficient : difference.coeff 0 ≠ 0 := by
    have hlen : 0 < (castCoefficients field
        Cryptopals.SchoofPsi11ScanData.firstXPower).length := by
      simp [castCoefficients_length, first_x_length]
    change (fromCoefficients (castCoefficients field
      Cryptopals.SchoofPsi11ScanData.firstXPower) - X).coeff 0 ≠ 0
    rw [coeff_sub, coeff_X_zero, sub_zero,
      fromCoefficients_coeff_in_range _ 0 hlen]
    decide +revert +kernel
  exact coefficient (by simpa using coeffZero)

theorem difference_at_classical_root
    {K : Type*} [Field K] (hom : ZMod field →+* K) (x : K)
    (root : ((W.preΨ (11 : ℤ)).map hom).eval x = 0) :
    difference.eval₂ hom x = x ^ field - x := by
  have xPower :=
    Cryptopals.SchoofPsi11FirstPointMeaning.first_x_at_classical_root
      hom x (0 : K) root
  have shape : Cryptopals.SchoofPsi11ScanData.firstX =
      ⟨Cryptopals.SchoofPsi11ScanData.firstXPower, []⟩ := by rfl
  rw [shape] at xPower
  have source :
      (fromCoefficients (castCoefficients field
        Cryptopals.SchoofPsi11ScanData.firstXPower)).eval₂ hom x =
          x ^ field := by
    simpa [Cryptopals.SchoofIntegerCertificate.integerPairAt,
      castCoefficients, fromCoefficients_empty] using xPower
  simp only [difference, eval₂_sub, eval₂_X, source]

theorem exists_root_with_frobenius_x_movement
    {K : Type*} [Field K] [IsAlgClosed K]
    [Algebra (ZMod field) K] :
    ∃ x : K, x ∈ (W.preΨ (11 : ℤ)).rootSet K ∧
      x ^ field ≠ x := by
  classical
  obtain ⟨x, root, nonzero⟩ :=
    Cryptopals.SchoofPsi11RootWitness.exists_root_with_nonzero_evaluation
      (K := K) difference difference_nonzero difference_short
  have eleven : (11 : ZMod field) ≠ 0 := by decide
  have psiNonzero : W.preΨ (11 : ℤ) ≠ 0 :=
    W.preΨ_ne_zero (by exact_mod_cast eleven)
  have rootEval : ((W.preΨ (11 : ℤ)).map
      (algebraMap (ZMod field) K)).eval x = 0 := by
    have h := (Polynomial.mem_rootSet_of_ne psiNonzero).mp root
    simpa only [Polynomial.aeval_def, Polynomial.eval₂_eq_eval_map] using h
  refine ⟨x, root, ?_⟩
  have evaluated := difference_at_classical_root
    (algebraMap (ZMod field) K) x rootEval
  rw [evaluated] at nonzero
  exact sub_ne_zero.mp nonzero

theorem exists_eleven_torsion_point_moved_x
    {K : Type*} [Field K] [IsAlgClosed K] [DecidableEq K]
    [Algebra (ZMod field) K] [CharP K field]
    [(Cryptopals.QuadraticTwistCount.shortCurve
      ((-95051 : ℤ) : K) ((11279326 : ℤ) : K)).IsElliptic] :
    ∃ point : (Cryptopals.QuadraticTwistCount.shortCurve
        ((-95051 : ℤ) : K) ((11279326 : ℤ) : K)).Point,
      11 • point = 0 ∧
      Cryptopals.SchoofTorsionFibers.xCoord
        ((-95051 : ℤ) : K) ((11279326 : ℤ) : K)
        (Cryptopals.SchoofFrobeniusPoint.shortCurveFrobenius
          (K := K) (-95051) 11279326 field point) ≠
      Cryptopals.SchoofTorsionFibers.xCoord
        ((-95051 : ℤ) : K) ((11279326 : ℤ) : K) point := by
  obtain ⟨x, root, moved⟩ :=
    exists_root_with_frobenius_x_movement (K := K)
  obtain ⟨point, nonzero, killed, xCoord⟩ :=
    Cryptopals.SchoofPsi11PublishedRootLaw.published_psi11_roots_lift_to_torsion
      x root
  refine ⟨point, killed, ?_⟩
  rw [Cryptopals.SchoofPsi3ProjectiveRoot.shortCurveFrobenius_xCoord_of_nonzero
    field (-95051) 11279326 point nonzero, xCoord]
  exact moved

end Cryptopals.SchoofPsi11ScalarTenWitness
