import SchoofPsi3TorsionCount
import SchoofFrobeniusPoint

/-! Frobenius acts as a permutation of the nine geometric three-torsion
    points. This is the finite torsion action behind the first odd Schoof
    residue, rather than an assumption about a trace candidate. -/
namespace Cryptopals.SchoofPsi3Frobenius

open Cryptopals.QuadraticTwistCount
open Cryptopals.SchoofFrobeniusPoint

/-- Any injective curve endomorphism permutes a finite torsion kernel. -/
theorem injective_endomorphism_bijOn_torsion
    {G : Type*} [AddCommGroup G] (f : G →+ G)
    (injective : Function.Injective f) (n : ℕ)
    (finite : ({point : G | n • point = 0} : Set G).Finite) :
    Set.BijOn f {point : G | n • point = 0}
      {point : G | n • point = 0} := by
  have mapsTo : Set.MapsTo f {point : G | n • point = 0}
      {point : G | n • point = 0} := by
    intro point member
    change n • f point = 0
    rw [← map_nsmul, member, map_zero]
  exact (finite.injOn_iff_bijOn_of_mapsTo mapsTo).mp injective.injOn

/-- The actual coordinate-power Frobenius permutes all nine geometric
    three-torsion points of a nonsingular short curve. -/
theorem frobenius_bijOn_three_torsion (p : ℕ) [Fact (Nat.Prime p)]
    (a b : ℤ) (large : 3 < p)
    (nonsingular : 4 * (a : ZMod p) ^ 3 +
      27 * (b : ZMod p) ^ 2 ≠ 0)
    {K : Type*} [Field K] [IsAlgClosed K] [DecidableEq K]
    [Algebra (ZMod p) K] [CharP K p]
    [(shortCurve (a : K) (b : K)).IsElliptic] :
    Set.BijOn (shortCurveFrobenius (K := K) a b p)
      {point : (shortCurve (a : K) (b : K)).Point | 3 • point = 0}
      {point : (shortCurve (a : K) (b : K)).Point | 3 • point = 0} := by
  have nonzeroFinite :
      ({point : (shortCurve (a : K) (b : K)).Point |
        point ≠ 0 ∧ 3 • point = 0} : Set _).Finite := by
    have ha : (algebraMap (ZMod p) K) (a : ZMod p) = (a : K) := by
      exact map_intCast (algebraMap (ZMod p) K) a
    have hb : (algebraMap (ZMod p) K) (b : ZMod p) = (b : K) := by
      exact map_intCast (algebraMap (ZMod p) K) b
    have elliptic : (shortCurve ((algebraMap (ZMod p) K) (a : ZMod p))
      ((algebraMap (ZMod p) K) (b : ZMod p))).IsElliptic := by
      simpa only [ha, hb] using
        (inferInstance : (shortCurve (a : K) (b : K)).IsElliptic)
    have h :=
      @Cryptopals.SchoofPsi3TorsionCount.psi3_nonzero_torsion_finite
        p _ a b large nonsingular K _ _ _ _ elliptic
    rw [ha, hb] at h
    exact h
  have full : ({point : (shortCurve (a : K) (b : K)).Point |
      3 • point = 0} : Set _) =
      insert 0 {point | point ≠ 0 ∧ 3 • point = 0} := by
    ext point
    simp only [Set.mem_ofPred_eq, Set.mem_insert_iff]
    constructor
    · intro order
      by_cases zero : point = 0
      · exact Or.inl zero
      · exact Or.inr ⟨zero, order⟩
    · rintro (rfl | ⟨_, order⟩)
      · simp
      · exact order
  have finite : ({point : (shortCurve (a : K) (b : K)).Point |
      3 • point = 0} : Set _).Finite := by
    rw [full]
    exact nonzeroFinite.insert 0
  exact injective_endomorphism_bijOn_torsion
    (shortCurveFrobenius (K := K) a b p)
    (shortCurveFrobenius_injective (K := K) a b p) 3 finite

end Cryptopals.SchoofPsi3Frobenius
