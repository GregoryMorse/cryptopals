import SEAElkiesEigenvalue
import SchoofPrimeResidue

/-! A nonconstant verified torsion factor supplies an exact-order point.
This removes any supplied point/order witness from the general Elkies trace
theorem. The uniform coordinate eigenvalue test is still an explicit
obligation for the quotient implementation, not an assumed modular theorem.
-/
namespace Cryptopals.SEAElkiesKernel

open Polynomial
open Cryptopals.QuadraticTwistCount

theorem factor_root_exact_order {K : Type} [Field K] [DecidableEq K]
    (a b : K) [(shortCurve a b).IsElliptic]
    (ell : Nat) (prime : Nat.Prime ell) (odd : ell % 2 = 1)
    (kernel : Polynomial K)
    (divides : kernel ∣ (SchoofTorsionRing.shortCurve a b).preΨ (ell : Int))
    (x y : K) (point : (shortCurve a b).Nonsingular x y)
    (root : kernel.eval x = 0) :
    addOrderOf (WeierstrassCurve.Affine.Point.some x y point) = ell := by
  have original : ((SchoofTorsionRing.shortCurve a b).preΨ (ell : Int)).eval x = 0 := by
    obtain ⟨quotient, equal⟩ := divides
    rw [equal, Polynomial.eval_mul, root, zero_mul]
  exact SchoofTraceCRT.prime_torsion_exact_order ell prime _ (by simp)
    ((SchoofDivisionRoots.odd_root_iff_torsion a b ell odd x y point).mp original)

theorem factor_supplies_point (p ell : Nat) [Fact (Nat.Prime p)]
    (a b : Int) {K : Type} [Field K] [DecidableEq K] [IsAlgClosed K]
    [Algebra (ZMod p) K]
    [(shortCurve (a : ZMod p) (b : ZMod p)).IsElliptic]
    (prime : Nat.Prime ell) (odd : ell % 2 = 1)
    (kernel : Polynomial (ZMod p)) (positive : 0 < kernel.natDegree)
    (divides : kernel ∣ (SchoofTorsionRing.shortCurve (a : ZMod p) (b : ZMod p)).preΨ (ell : Int)) :
    letI := SchoofPrimeResidue.short_curve_isElliptic (K := K) p a b
    ∃ (x y : K) (point : (shortCurve (a : K) (b : K)).Nonsingular x y),
      kernel.eval₂ (algebraMap (ZMod p) K) x = 0 ∧
      addOrderOf (WeierstrassCurve.Affine.Point.some x y point) = ell := by
  have := SchoofPrimeResidue.short_curve_isElliptic (K := K) p a b
  let hom := algebraMap (ZMod p) K
  have nonconstant : (kernel.map hom).degree ≠ 0 := by
    rw [Polynomial.degree_map_eq_of_injective hom.injective]
    exact (Polynomial.natDegree_pos_iff_degree_pos.mp positive).ne'
  obtain ⟨x, root⟩ := IsAlgClosed.exists_root (kernel.map hom) nonconstant
  obtain ⟨y, square⟩ := IsAlgClosed.exists_pow_nat_eq
    (x ^ 3 + (a : K) * x + (b : K)) (by decide : 0 < 2)
  have onCurve : (shortCurve (a : K) (b : K)).Nonsingular x y := by
    apply (shortCurve (a : K) (b : K)).equation_iff_nonsingular.mp
    rw [(shortCurve (a : K) (b : K)).equation_iff]
    simpa [shortCurve] using square
  have root' : kernel.eval₂ hom x = 0 := by
    rw [Polynomial.eval₂_eq_eval_map]
    exact root
  have killed := (SchoofDivisionRoots.integer_odd_root_iff_torsion
    p hom a b ell odd x y onCurve).mp (by
      obtain ⟨quotient, equal⟩ := divides
      rw [equal, Polynomial.eval₂_mul, root', zero_mul])
  exact ⟨x, y, onCurve, root',
    SchoofTraceCRT.prime_torsion_exact_order ell prime _ (by simp) killed⟩

theorem trace_of_verified_factor (p ell : Nat)
    [Fact (Nat.Prime p)] [Fact (Nat.Prime ell)]
    (a b : Int) {K : Type} [Field K] [DecidableEq K] [IsAlgClosed K]
    [Algebra (ZMod p) K] [CharP K p]
    [(shortCurve (a : ZMod p) (b : ZMod p)).IsElliptic]
    (odd : ell % 2 = 1) (distinct : (p : ZMod ell) ≠ 0)
    (kernel : Polynomial (ZMod p)) (positive : 0 < kernel.natDegree)
    (divides : kernel ∣ (SchoofTorsionRing.shortCurve (a : ZMod p) (b : ZMod p)).preΨ (ell : Int))
    (eigenvalue : Int)
    (eigen : ∀ x y (point : (shortCurve (a : K) (b : K)).Nonsingular x y),
      kernel.eval₂ (algebraMap (ZMod p) K) x = 0 →
      SchoofFrobeniusPoint.shortCurveFrobenius a b p
        (WeierstrassCurve.Affine.Point.some x y point) =
      eigenvalue • WeierstrassCurve.Affine.Point.some x y point) :
    (SchoofGeneralFrobenius.actualTrace p a b : ZMod ell) =
      (eigenvalue : ZMod ell) + (p : ZMod ell) / (eigenvalue : ZMod ell) := by
  obtain ⟨x, y, point, root, order⟩ := factor_supplies_point
    (K := K) p ell a b (Fact.out : Nat.Prime ell) odd kernel positive divides
  exact SEAElkiesEigenvalue.short_curve_trace_from_signed_eigenvalue
    p ell a b _ eigenvalue order (eigen x y point root) distinct

end Cryptopals.SEAElkiesKernel
