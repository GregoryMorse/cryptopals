import Mathlib.NumberTheory.LegendreSymbol.QuadraticChar.Basic
import Mathlib.AlgebraicGeometry.EllipticCurve.Affine.Point
import Mathlib.Tactic
import CurvePointCount

/-! Counting the paired fibers of a quadratic twist over an odd finite field. -/
namespace Cryptopals.QuadraticTwistCount

open Finset
set_option linter.unusedSectionVars false

variable {K : Type*} [Field K] [Fintype K] [DecidableEq K]

def rootCount (t : K) : Nat :=
  #{y : K | y ^ 2 = t}.toFinset

theorem rootCount_eq_zero_iff (t : K) :
    rootCount t = 0 ↔ ¬ ∃ y : K, y ^ 2 = t := by
  simp [rootCount, Finset.card_eq_zero]

def AffineSolutions (f : K → K) : Type _ :=
  {point : K × K // point.2 ^ 2 = f point.1}

noncomputable instance affineSolutionsFintype (f : K → K) :
    Fintype (AffineSolutions f) := by
  classical
  unfold AffineSolutions
  infer_instance

theorem affineSolutions_card_eq_sum (f : K → K) :
    Fintype.card (AffineSolutions f) =
      ∑ x : K, rootCount (f x) := by
  classical
  let equivalence : AffineSolutions f ≃
      (Σ x : K, {y : K // y ^ 2 = f x}) := {
    toFun point := ⟨point.1.1, ⟨point.1.2, point.2⟩⟩
    invFun point := ⟨(point.1, point.2.1), point.2.2⟩
    left_inv := by
      intro ⟨⟨x, y⟩, proof⟩
      rfl
    right_inv := by
      intro ⟨x, ⟨y, proof⟩⟩
      rfl
  }
  calc
    Fintype.card (AffineSolutions f) =
        Fintype.card (Σ x : K, {y : K // y ^ 2 = f x}) :=
      Fintype.card_congr equivalence
    _ = ∑ x : K, Fintype.card {y : K // y ^ 2 = f x} :=
      Fintype.card_sigma
    _ = ∑ x : K, rootCount (f x) := by
      apply Finset.sum_congr rfl
      intro x _
      simp [rootCount, Fintype.card_subtype]

/-- For every field element, a nonsquare multiplier exchanges square and
    nonsquare fibers. At zero, both fibers have one root. Thus their root
    counts always sum to two. -/
theorem paired_roots (d t : K)
    (odd : ringChar K ≠ 2)
    (nonsquare : quadraticChar K d = -1) :
    rootCount t + rootCount (d * t) = 2 := by
  have left := quadraticChar_card_sqrts odd t
  have right := quadraticChar_card_sqrts odd (d * t)
  have character : quadraticChar K (d * t) = -(quadraticChar K t) := by
    rw [map_mul, nonsquare]
    ring
  have integer : (rootCount t : ℤ) + (rootCount (d * t) : ℤ) = 2 := by
    dsimp [rootCount]
    rw [left, right, character]
    ring
  exact_mod_cast integer

/-- An x-coordinate with no lift on the base equation always lifts on its
    quadratic twist. This covers the host's off-curve coordinate filter. -/
theorem twist_lift_of_no_base_lift (d t : K)
    (odd : ringChar K ≠ 2)
    (nonsquare : quadraticChar K d = -1)
    (no_base : ¬ ∃ y : K, y ^ 2 = t) :
    ∃ y : K, y ^ 2 = d * t := by
  have left : rootCount t = 0 := (rootCount_eq_zero_iff t).mpr no_base
  have pair := paired_roots d t odd nonsquare
  have right : rootCount (d * t) ≠ 0 := by omega
  exact Classical.byContradiction (fun no_twist =>
    right ((rootCount_eq_zero_iff (d * t)).mpr no_twist))

/-- For any polynomial or arbitrary function `f`, the two affine equations
    `y² = f(x)` and `y² = d f(x)` together have exactly `2q` solutions. -/
theorem paired_affine_fibers (d : K) (f : K → K)
    (odd : ringChar K ≠ 2)
    (nonsquare : quadraticChar K d = -1) :
    (∑ x : K, rootCount (f x)) +
      (∑ x : K, rootCount (d * f x)) = 2 * Fintype.card K := by
  rw [← Finset.sum_add_distrib]
  simp only [paired_roots d _ odd nonsquare]
  simp
  omega

theorem paired_affine_solutions (d : K) (f : K → K)
    (odd : ringChar K ≠ 2)
    (nonsquare : quadraticChar K d = -1) :
    Fintype.card (AffineSolutions f) +
      Fintype.card (AffineSolutions (fun x => d * f x)) =
        2 * Fintype.card K := by
  rw [affineSolutions_card_eq_sum, affineSolutions_card_eq_sum]
  exact paired_affine_fibers d f odd nonsquare

def scaledTwistPolynomial (d : K) (f : K → K) (x : K) : K :=
  d ^ 3 * f (x / d)

/-- The customary short-Weierstrass twist scales both affine coordinates by
    `d`; its polynomial is `d³ f(x/d)`. -/
def scaledTwistAffineEquiv (d : K) (f : K → K) (nonzero : d ≠ 0) :
    AffineSolutions (fun x => d * f x) ≃
      AffineSolutions (scaledTwistPolynomial d f) where
  toFun
    | ⟨(x, y), proof⟩ =>
      ⟨(d * x, d * y), by
        change (d * y) ^ 2 = d ^ 3 * f ((d * x) / d)
        have cancel : (d * x) / d = x := by field_simp [nonzero]
        have equation : y ^ 2 = d * f x := proof
        rw [cancel]
        calc
          (d * y) ^ 2 = d ^ 2 * y ^ 2 := by ring
          _ = d ^ 2 * (d * f x) := by rw [equation]
          _ = d ^ 3 * f x := by ring⟩
  invFun
    | ⟨(x, y), proof⟩ =>
      ⟨(x / d, y / d), by
        change (y / d) ^ 2 = d * f (x / d)
        have equation : y ^ 2 = d ^ 3 * f (x / d) := proof
        calc
          (y / d) ^ 2 = y ^ 2 / d ^ 2 := by field_simp [nonzero]
          _ = (d ^ 3 * f (x / d)) / d ^ 2 := by rw [equation]
          _ = d * f (x / d) := by field_simp [nonzero]⟩
  left_inv := by
    intro ⟨(x, y), proof⟩
    apply Subtype.ext
    apply Prod.ext <;> simp [nonzero]
  right_inv := by
    intro ⟨(x, y), proof⟩
    apply Subtype.ext
    apply Prod.ext <;> field_simp [nonzero]

/-- Counting affine points on the scaled short-Weierstrass twist is the
    same as counting the nonsquare-multiplied right-hand side. -/
theorem scaledTwistAffine_card (d : K) (f : K → K) (nonzero : d ≠ 0) :
    Fintype.card (AffineSolutions (scaledTwistPolynomial d f)) =
      Fintype.card (AffineSolutions (fun x => d * f x)) :=
  (Fintype.card_congr (scaledTwistAffineEquiv d f nonzero)).symm

/-- The actual two affine equations, including their coordinate change,
    have a combined cardinality of twice the field size. -/
theorem paired_scaled_twist_affine_card (d : K) (f : K → K)
    (odd : ringChar K ≠ 2)
    (nonsquare : quadraticChar K d = -1) (nonzero : d ≠ 0) :
    Fintype.card (AffineSolutions f) +
      Fintype.card (AffineSolutions (scaledTwistPolynomial d f)) =
        2 * Fintype.card K := by
  rw [scaledTwistAffine_card d f nonzero]
  exact paired_affine_solutions d f odd nonsquare

/-- For `f(x) = x³ + ax + b`, the scaled polynomial has the conventional
    short-Weierstrass coefficients `a d²` and `b d³`. -/
theorem scaled_short_cubic (d a b x : K) (nonzero : d ≠ 0) :
    scaledTwistPolynomial d (fun z => z ^ 3 + a * z + b) x =
      x ^ 3 + (a * d ^ 2) * x + b * d ^ 3 := by
  unfold scaledTwistPolynomial
  field_simp [nonzero]

def shortCurve (a b : K) : WeierstrassCurve.Affine K :=
  ⟨0, 0, 0, a, b⟩

theorem shortCurve_equation_iff (a b x y : K) :
    (shortCurve a b).Equation x y ↔ y ^ 2 = x ^ 3 + a * x + b := by
  rw [(shortCurve a b).equation_iff]
  simp [shortCurve]

theorem shortCurve_card (a b : K) [(shortCurve a b).IsElliptic] :
    Nat.card (shortCurve a b).Point =
      Fintype.card (AffineSolutions (fun x => x ^ 3 + a * x + b)) + 1 := by
  classical
  let e : {xy : K × K // (shortCurve a b).Equation xy.1 xy.2} ≃
      AffineSolutions (fun x => x ^ 3 + a * x + b) :=
    Equiv.subtypeEquiv (Equiv.refl (K × K)) (by
      intro xy
      exact shortCurve_equation_iff a b xy.1 xy.2)
  rw [Cryptopals.CurvePointCount.card_eq_affine_card_add_one]
  exact congrArg (· + 1) (by
    rw [Nat.card_congr e]
    exact Nat.card_eq_fintype_card)

theorem paired_short_curve_card (d a b : K)
    [(shortCurve a b).IsElliptic]
    [(shortCurve (a * d ^ 2) (b * d ^ 3)).IsElliptic]
    (odd : ringChar K ≠ 2)
    (nonsquare : quadraticChar K d = -1) (nonzero : d ≠ 0) :
    Nat.card (shortCurve a b).Point +
      Nat.card (shortCurve (a * d ^ 2) (b * d ^ 3)).Point =
        2 * Fintype.card K + 2 := by
  rw [shortCurve_card, shortCurve_card]
  have eq_polynomial :
      (fun x : K => x ^ 3 + (a * d ^ 2) * x + b * d ^ 3) =
        scaledTwistPolynomial d (fun x => x ^ 3 + a * x + b) := by
    funext x
    exact (scaled_short_cubic d a b x nonzero).symm
  rw [eq_polynomial]
  have pair := paired_scaled_twist_affine_card d
    (fun x : K => x ^ 3 + a * x + b) odd nonsquare nonzero
  omega

end Cryptopals.QuadraticTwistCount
