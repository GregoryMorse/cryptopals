import SchoofPsi11RootBridge
import SchoofPsi11PublishedRootLaw
import SchoofPsi3ProjectiveRoot

/-! A concrete base-field Ψ₁₁ root. Its geometric lift has Frobenius
    x-coordinate fixed, which rules out scalar action by 4. -/
namespace Cryptopals.SchoofPsi11RationalRoot

private abbrev field : ℕ := 233970423115425145524320034830162017933
private instance : Fact (Nat.Prime field) :=
  ⟨by simpa [field] using
    Cryptopals.PrattField.published_field_prime_literal⟩

private abbrev W : WeierstrassCurve (ZMod field) :=
  Cryptopals.SchoofTorsionRing.shortCurve
    (-95051 : ZMod field) (11279326 : ZMod field)

def root : ZMod field := 105888069003703096891937904030103459823

set_option maxRecDepth 8192
set_option maxHeartbeats 0

def evalList (coefficients : List (ZMod field)) (x : ZMod field) : ZMod field :=
  match coefficients with
  | [] => 0
  | head :: tail => head + x * evalList tail x

theorem fromCoefficients_evalList (coefficients : List (ZMod field))
    (x : ZMod field) :
    (Cryptopals.SchoofTorsionRing.fromCoefficients coefficients).eval x =
      evalList coefficients x := by
  induction coefficients with
  | nil =>
      simp [evalList, Cryptopals.SchoofTorsionRing.fromCoefficients_empty]
  | cons head tail ih =>
      rw [Cryptopals.SchoofTorsionRing.fromCoefficients_cons]
      simp [evalList, ih, Polynomial.eval_add, Polynomial.eval_mul]

theorem classical_root : (W.preΨ (11 : ℤ)).eval root = 0 := by
  rw [← Cryptopals.SchoofPsi11RootBridge.source_represents_classical]
  rw [fromCoefficients_evalList]
  decide +kernel

theorem root_in_geometric_extension
    {K : Type*} [Field K] [DecidableEq K]
    [Algebra (ZMod field) K] :
    algebraMap (ZMod field) K root ∈
      (W.preΨ (11 : ℤ)).rootSet K := by
  have eleven : (11 : ZMod field) ≠ 0 := by decide
  have psiNonzero : W.preΨ (11 : ℤ) ≠ 0 :=
    W.preΨ_ne_zero (by exact_mod_cast eleven)
  apply (Polynomial.mem_rootSet_of_ne psiNonzero).mpr
  change (W.preΨ (11 : ℤ)).eval₂ (algebraMap (ZMod field) K)
    (algebraMap (ZMod field) K root) = 0
  rw [Polynomial.eval₂_at_apply, classical_root, map_zero]

theorem embedded_root_frobenius_fixed
    {K : Type*} [Field K] [Algebra (ZMod field) K] :
    (algebraMap (ZMod field) K root) ^ field =
      algebraMap (ZMod field) K root := by
  rw [← map_pow, ZMod.pow_card]

theorem exists_eleven_torsion_point_fixed_x
    {K : Type*} [Field K] [IsAlgClosed K] [DecidableEq K]
    [Algebra (ZMod field) K] [CharP K field]
    [(Cryptopals.QuadraticTwistCount.shortCurve
      ((-95051 : ℤ) : K) ((11279326 : ℤ) : K)).IsElliptic] :
    ∃ point : (Cryptopals.QuadraticTwistCount.shortCurve
        ((-95051 : ℤ) : K) ((11279326 : ℤ) : K)).Point,
      point ≠ 0 ∧ 11 • point = 0 ∧
      Cryptopals.SchoofTorsionFibers.xCoord
        ((-95051 : ℤ) : K) ((11279326 : ℤ) : K)
        (Cryptopals.SchoofFrobeniusPoint.shortCurveFrobenius
          (K := K) (-95051) 11279326 field point) =
      Cryptopals.SchoofTorsionFibers.xCoord
        ((-95051 : ℤ) : K) ((11279326 : ℤ) : K) point := by
  obtain ⟨point, nonzero, killed, xCoord⟩ :=
    Cryptopals.SchoofPsi11PublishedRootLaw.published_psi11_roots_lift_to_torsion
      (algebraMap (ZMod field) K root)
      (root_in_geometric_extension (K := K))
  refine ⟨point, nonzero, killed, ?_⟩
  rw [Cryptopals.SchoofPsi3ProjectiveRoot.shortCurveFrobenius_xCoord_of_nonzero
    field (-95051) 11279326 point nonzero, xCoord,
    embedded_root_frobenius_fixed]

end Cryptopals.SchoofPsi11RationalRoot
