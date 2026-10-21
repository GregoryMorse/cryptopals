import SEAElkiesCyclicKernel
import TauCeti.AlgebraicGeometry.EllipticCurve.Isogeny.Velu.Coordinates
import TauCeti.FieldTheory.FunctionField.Differential.Kaehler
import TauCeti.AlgebraicGeometry.EllipticCurve.Affine.FunctionField.Separating
import TauCeti.AlgebraicGeometry.EllipticCurve.Affine.InvariantDifferential
import Mathlib.RingTheory.Derivation.Basic
import Mathlib.Algebra.Polynomial.Derivative
import Mathlib.Tactic

set_option autoImplicit false

/-! Reindex the normalized Vélu pullback into the `P,-P` pairs used in
Schoof's section-8 kernel formula. This is finite group algebra and does
not yet establish the target Weierstrass Laurent coefficients. -/
namespace Cryptopals.SEAElkiesVeluPair

open SEAElkiesCyclicKernel QuadraticTwistCount WeierstrassCurve WeierstrassCurve.Affine

/-- An odd cyclic sum consists of its identity term and one pair for each
distinct nonzero abscissa. No evenness assumption on `f` is required. -/
theorem cyclic_pair_indexed_sum {G R : Type*}
    [AddCommGroup G] [AddCommMonoid R]
    (point : G) (d : ℕ) (order : addOrderOf point = 2 * d + 1)
    (f : G → R) :
    (∑ n : Fin (2 * d + 1), f (n.val • point)) =
      f 0 + ∑ i : Fin d,
        (f (halfPoint point d i) + f (-halfPoint point d i)) := by
  classical
  rw [Fin.sum_univ_succ]
  simp only [Fin.val_zero, zero_nsmul, Fin.val_succ]
  have splitSum := Fin.sum_univ_add
    (fun n : Fin (d + d) => f ((n.val + 1) • point))
  have split : (∑ n : Fin (2 * d), f ((n.val + 1) • point)) =
      (∑ i : Fin d, f (halfPoint point d i)) +
        ∑ j : Fin d, f ((d + j.val + 1) • point) := by
    rw [show 2 * d = d + d by omega]
    simpa [halfPoint, Nat.add_comm] using splitSum
  rw [split]
  have reverse : (∑ j : Fin d, f ((d + j.val + 1) • point)) =
      ∑ i : Fin d, f (-halfPoint point d i) := by
    calc
      _ = ∑ j : Fin d, f (-halfPoint point d j.rev) := by
        apply Finset.sum_congr rfl
        intro j _
        rw [complementary_multiples point (2 * d + 1)
          (d + j.val + 1) (j.rev.val + 1) order
          (by simp only [Fin.val_rev]; have := j.isLt; omega)]
        rfl
      _ = _ := Equiv.sum_comp Fin.revPerm
        (fun i : Fin d => f (-halfPoint point d i))
  rw [reverse, ← Finset.sum_add_distrib]

/-- The same paired reindexing for the actual finite cyclic subgroup used
by the Vélu quotient. -/
theorem cyclic_subgroup_pair_sum {G R : Type*}
    [AddCommGroup G] [AddCommMonoid R]
    (point : G) (d : ℕ) (order : addOrderOf point = 2 * d + 1)
    (f : G → R) :
    letI := cyclicFintype point d order
    (∑ Q : AddSubgroup.zmultiples point, f (Q : G)) =
      f 0 + ∑ i : Fin d,
        (f (halfPoint point d i) + f (-halfPoint point d i)) := by
  let _ := cyclicFintype point d order
  have finiteOrder : IsOfFinAddOrder point :=
    (addOrderOf_pos_iff).mp (by rw [order]; omega)
  have enumeration :
      (∑ n : Fin (addOrderOf point), f (n.val • point)) =
        ∑ Q : AddSubgroup.zmultiples point, f (Q : G) := by
    simpa only [finEquivZMultiples_apply] using
      Equiv.sum_comp (finEquivZMultiples finiteOrder)
        (fun Q => f (Q : G))
  rw [← enumeration, Fin.sum_univ_eq_sum_range
    (fun n => f (n • point)), order]
  have paired := cyclic_pair_indexed_sum point d order f
  rwa [Fin.sum_univ_eq_sum_range (fun n => f (n • point))] at paired

/-- Vélu's normalized sum in abstract form: an even abscissa cancels at
the identity and contributes twice per `P,-P` pair, while the translated
coordinate must retain both signs separately. -/
theorem normalized_cyclic_pair_sum {G R : Type*}
    [AddCommGroup G] [CommRing R]
    (point : G) (d : ℕ) (order : addOrderOf point = 2 * d + 1)
    (translated abscissa : G → R)
    (zeroX : abscissa 0 = 0)
    (negX : ∀ P, abscissa (-P) = abscissa P) :
    letI := cyclicFintype point d order
    (∑ Q : AddSubgroup.zmultiples point,
        (translated (Q : G) - abscissa (Q : G))) =
      translated 0 +
        ∑ i : Fin d,
          (translated (halfPoint point d i) +
            translated (-halfPoint point d i) -
            2 * abscissa (halfPoint point d i)) := by
  rw [cyclic_subgroup_pair_sum point d order
    (fun Q => translated Q - abscissa Q), zeroX, sub_zero]
  congr 1
  apply Finset.sum_congr rfl
  intro i _
  rw [negX]
  ring

/-- Specialize the compact pair formula to Vélu's normalized x-coordinate
without expanding the isogeny or its quotient curve. -/
theorem velu_x_as_kernel_pairs {K : Type*} [Field K] [DecidableEq K]
    (W : Affine K) [W.IsElliptic]
    (point : (W⁄K).toAffine.Point) (d : ℕ)
    (order : addOrderOf point = 2 * d + 1) :
    letI := cyclicFintype point d order
    veluX W (AddSubgroup.zmultiples point) =
      W.genericX +
        ∑ i : Fin d,
          (translation W (halfPoint point d i) W.genericX +
            translation W (-halfPoint point d i) W.genericX -
            2 * algebraMap K W.FunctionField
              (Point.xCoord (halfPoint point d i))) := by
  let _ := cyclicFintype point d order
  have zeroX :
      (fun Q : (W⁄K).toAffine.Point =>
        algebraMap K W.FunctionField (Point.xCoord Q)) 0 = 0 := by simp
  have negX : ∀ Q : (W⁄K).toAffine.Point,
      (fun Q => algebraMap K W.FunctionField (Point.xCoord Q)) (-Q) =
        algebraMap K W.FunctionField (Point.xCoord Q) := by
    intro Q
    simp only [Point.xCoord_neg]
  have paired := normalized_cyclic_pair_sum point d order
    (fun Q : (W⁄K).toAffine.Point => translation W Q W.genericX)
    (fun Q => algebraMap K W.FunctionField (Point.xCoord Q))
    zeroX negX
  have huniv :
      (@Finset.univ (AddSubgroup.zmultiples point)
        (cyclicFintype point d order)) =
      (@Finset.univ (AddSubgroup.zmultiples point)
        (Fintype.ofFinite (AddSubgroup.zmultiples point))) := by
    ext Q
    simp
  rw [huniv] at paired
  simpa only [veluX, translation_zero, AlgEquiv.one_apply] using paired

/-- The short-Weierstrass algebra behind one `P,-P` pair in Vélu's x-map.
The two group-law slopes eliminate the varying y-coordinate. -/
theorem paired_short_weierstrass_rational {F : Type*} [Field F]
    (a b X Y u v : F)
    (source : Y ^ 2 = X ^ 3 + a * X + b)
    (kernel : v ^ 2 = u ^ 3 + a * u + b)
    (distinct : X ≠ u) :
    ((Y - v) / (X - u)) ^ 2 - X - 2 * u +
        (((Y + v) / (X - u)) ^ 2 - X - 2 * u) =
      2 * (3 * u ^ 2 + a) / (X - u) +
        4 * (u ^ 3 + a * u + b) / (X - u) ^ 2 := by
  have hsub : X - u ≠ 0 := sub_ne_zero.mpr distinct
  field_simp
  linear_combination 2 * source + 2 * kernel

/-- The actual translation of the generic x-coordinate by a finite point
uses the ordinary short-Weierstrass secant slope. -/
theorem short_translation_x_slope {K : Type*} [Field K] [DecidableEq K]
    (a b u v : K) [(shortCurve a b).IsElliptic]
    (h : ((shortCurve a b)⁄K).toAffine.Nonsingular u v) :
    let W := shortCurve a b
    translation W (.some u v h) W.genericX =
      ((W.genericY - algebraMap K W.FunctionField v) /
          (W.genericX - algebraMap K W.FunctionField u)) ^ 2 -
        W.genericX - algebraMap K W.FunctionField u := by
  dsimp only
  rw [translation_apply_genericX_some,
    slope_of_X_ne (genericX_ne_algebraMap (shortCurve a b) u)]
  have ha1 : (((shortCurve a b)⁄(shortCurve a b).FunctionField).toAffine).a₁ = 0 := by
    change algebraMap K (shortCurve a b).FunctionField (0 : K) = 0
    simp
  have ha2 : (((shortCurve a b)⁄(shortCurve a b).FunctionField).toAffine).a₂ = 0 := by
    change algebraMap K (shortCurve a b).FunctionField (0 : K) = 0
    simp
  simp only [addX, ha1, ha2, zero_mul, add_zero, sub_zero]

/-- The generic point satisfies the short-Weierstrass cubic after base
change from the coefficient field into its function field. -/
theorem short_generic_equation {K : Type*} [Field K] [DecidableEq K]
    (a b : K) [(shortCurve a b).IsElliptic] :
    let W := shortCurve a b
    W.genericY ^ 2 = W.genericX ^ 3 +
      algebraMap K W.FunctionField a * W.genericX +
      algebraMap K W.FunctionField b := by
  dsimp only
  have hg := equation_genericX_genericY (shortCurve a b)
  rw [Affine.equation_iff] at hg
  have ha1 : (((shortCurve a b)⁄(shortCurve a b).FunctionField).toAffine).a₁ = 0 := by
    change algebraMap K (shortCurve a b).FunctionField (0 : K) = 0
    simp
  have ha2 : (((shortCurve a b)⁄(shortCurve a b).FunctionField).toAffine).a₂ = 0 := by
    change algebraMap K (shortCurve a b).FunctionField (0 : K) = 0
    simp
  have ha3 : (((shortCurve a b)⁄(shortCurve a b).FunctionField).toAffine).a₃ = 0 := by
    change algebraMap K (shortCurve a b).FunctionField (0 : K) = 0
    simp
  have ha4 : (((shortCurve a b)⁄(shortCurve a b).FunctionField).toAffine).a₄ =
      algebraMap K (shortCurve a b).FunctionField a := rfl
  have ha6 : (((shortCurve a b)⁄(shortCurve a b).FunctionField).toAffine).a₆ =
      algebraMap K (shortCurve a b).FunctionField b := rfl
  simpa only [ha1, ha2, ha3, ha4, ha6, zero_mul, add_zero] using hg

/-- A base-changed finite point satisfies the same short-Weierstrass
equation as the source curve. -/
theorem short_basepoint_equation {K : Type*} [Field K] [DecidableEq K]
    (a b u v : K) [(shortCurve a b).IsElliptic]
    (h : ((shortCurve a b)⁄K).toAffine.Nonsingular u v) :
    v ^ 2 = u ^ 3 + a * u + b := by
  have hp := h.1
  rw [Affine.equation_iff] at hp
  have ha1 : (((shortCurve a b)⁄K).toAffine).a₁ = 0 := by
    change algebraMap K K (0 : K) = 0
    simp
  have ha2 : (((shortCurve a b)⁄K).toAffine).a₂ = 0 := by
    change algebraMap K K (0 : K) = 0
    simp
  have ha3 : (((shortCurve a b)⁄K).toAffine).a₃ = 0 := by
    change algebraMap K K (0 : K) = 0
    simp
  have ha4 : (((shortCurve a b)⁄K).toAffine).a₄ = a := by
    change algebraMap K K a = a
    simp
  have ha6 : (((shortCurve a b)⁄K).toAffine).a₆ = b := by
    change algebraMap K K b = b
    simp
  simpa only [ha1, ha2, ha3, ha4, ha6, zero_mul, add_zero] using hp

/-- A genuine opposite-point pair in the normalized Vélu sum has an
explicit rational expression involving only its common x-coordinate. -/
theorem short_translation_pair_rational {K : Type*} [Field K] [DecidableEq K]
    (a b u v : K) [(shortCurve a b).IsElliptic]
    (h : ((shortCurve a b)⁄K).toAffine.Nonsingular u v) :
    let W := shortCurve a b
    let A := algebraMap K W.FunctionField
    translation W (.some u v h) W.genericX +
        translation W (-Point.some u v h) W.genericX - 2 * A u =
      2 * (3 * (A u) ^ 2 + A a) / (W.genericX - A u) +
        4 * ((A u) ^ 3 + A a * A u + A b) / (W.genericX - A u) ^ 2 := by
  dsimp only
  let W := shortCurve a b
  let A := algebraMap K W.FunctionField
  have hneg : ((W⁄K).toAffine).Nonsingular u (-v) := by
    simpa [negY, W, shortCurve] using
      (((W⁄K).toAffine.nonsingular_neg u v).mpr h)
  have hn : -(Point.some u v h : (W⁄K).toAffine.Point) =
      Point.some u (-v) hneg := by
    change Point.some u ((W⁄K).toAffine.negY u v)
        (((W⁄K).toAffine.nonsingular_neg u v).mpr h) =
      Point.some u (-v) hneg
    congr 1
    simp [negY, W, shortCurve]
  have hplus := short_translation_x_slope a b u v h
  have hminus := short_translation_x_slope a b u (-v) hneg
  have hsource : W.genericY ^ 2 = W.genericX ^ 3 +
      A a * W.genericX + A b := short_generic_equation a b
  have hkernel : (A v) ^ 2 = (A u) ^ 3 + A a * A u + A b := by
    simpa only [map_pow, map_add, map_mul] using
      congrArg A (short_basepoint_equation a b u v h)
  have rational := paired_short_weierstrass_rational
    (A a) (A b) W.genericX W.genericY (A u) (A v)
    hsource hkernel (genericX_ne_algebraMap W u)
  calc
    translation W (.some u v h) W.genericX +
        translation W (-Point.some u v h) W.genericX - 2 * A u =
      ((W.genericY - A v) / (W.genericX - A u)) ^ 2 -
          W.genericX - 2 * A u +
        (((W.genericY + A v) / (W.genericX - A u)) ^ 2 -
          W.genericX - 2 * A u) := by
        rw [hn, hplus, hminus]
        simp only [map_neg, sub_neg_eq_add]
        ring
    _ = _ := rational

/-- The paired rational formula for any nonidentity point, independent of
its chosen affine-coordinate constructor. -/
theorem short_translation_pair_rational_point {K : Type*}
    [Field K] [DecidableEq K]
    (a b : K) [(shortCurve a b).IsElliptic]
    (P : ((shortCurve a b)⁄K).toAffine.Point) (nonzero : P ≠ 0) :
    let W := shortCurve a b
    let A := algebraMap K W.FunctionField
    let u := Point.xCoord P
    translation W P W.genericX + translation W (-P) W.genericX -
        2 * A u =
      2 * (3 * (A u) ^ 2 + A a) / (W.genericX - A u) +
        4 * ((A u) ^ 3 + A a * A u + A b) / (W.genericX - A u) ^ 2 := by
  cases P with
  | zero => exact (nonzero rfl).elim
  | some u v h =>
      simpa only [Point.xCoord_some] using
        short_translation_pair_rational a b u v h

/-- The normalized Vélu x-coordinate of the entire odd cyclic subgroup,
written as a sum of rational functions in the distinct kernel abscissae. -/
theorem short_velu_x_rational_kernel_sum {K : Type*}
    [Field K] [DecidableEq K]
    (a b : K) [(shortCurve a b).IsElliptic]
    (point : ((shortCurve a b)⁄K).toAffine.Point) (d : ℕ)
    (order : addOrderOf point = 2 * d + 1) :
    let W := shortCurve a b
    let A := algebraMap K W.FunctionField
    let u : Fin d → K := fun i => Point.xCoord (halfPoint point d i)
    letI := cyclicFintype point d order
    veluX W (AddSubgroup.zmultiples point) =
      W.genericX + ∑ i : Fin d,
        (2 * (3 * (A (u i)) ^ 2 + A a) / (W.genericX - A (u i)) +
          4 * ((A (u i)) ^ 3 + A a * A (u i) + A b) /
            (W.genericX - A (u i)) ^ 2) := by
  dsimp only
  rw [velu_x_as_kernel_pairs (shortCurve a b) point d order]
  congr 1
  apply Finset.sum_congr rfl
  intro i _
  exact short_translation_pair_rational_point a b
    (halfPoint point d i) (half_point_nonzero point d order i)

/-- The exact rational identity behind the logarithmic-derivative form of
Schoof's kernel extraction. For `X = wp(z)`, its second-derivative equations
turn the parenthesized expression into `d²/dz² log(X-u)`. -/
theorem paired_rational_log_derivative_algebra {F : Type*} [Field F]
    (a b X u : F) (distinct : X ≠ u) :
    2 * (3 * u ^ 2 + a) / (X - u) +
        4 * (u ^ 3 + a * u + b) / (X - u) ^ 2 =
      2 * (X - u) -
        ((6 * X ^ 2 + 2 * a) / (X - u) -
          4 * (X ^ 3 + a * X + b) / (X - u) ^ 2) := by
  have hsub : X - u ≠ 0 := sub_ne_zero.mpr distinct
  field_simp
  ring

/-- Sum the single-pair logarithmic-derivative identity over all distinct
kernel abscissae, with the degree `2d+1` factor made explicit. -/
theorem rational_kernel_sum_log_form {F : Type*} [Field F]
    (a b X : F) (d : ℕ) (u : Fin d → F)
    (distinct : ∀ i, X ≠ u i) :
    let L : Fin d → F := fun i =>
      (6 * X ^ 2 + 2 * a) / (X - u i) -
        4 * (X ^ 3 + a * X + b) / (X - u i) ^ 2
    X + ∑ i : Fin d,
        (2 * (3 * (u i) ^ 2 + a) / (X - u i) +
          4 * ((u i) ^ 3 + a * u i + b) / (X - u i) ^ 2) =
      ((2 * d + 1 : ℕ) : F) * X -
        2 * (∑ i : Fin d, u i) - (∑ i : Fin d, L i) := by
  dsimp only
  have pairs : ∀ i : Fin d,
      2 * (3 * (u i) ^ 2 + a) / (X - u i) +
          4 * ((u i) ^ 3 + a * u i + b) / (X - u i) ^ 2 =
        2 * (X - u i) -
          ((6 * X ^ 2 + 2 * a) / (X - u i) -
            4 * (X ^ 3 + a * X + b) / (X - u i) ^ 2) := by
    intro i
    exact paired_rational_log_derivative_algebra a b X (u i) (distinct i)
  simp_rw [pairs]
  simp only [Finset.sum_sub_distrib, mul_sub, ← Finset.mul_sum,
    Finset.sum_const, Finset.card_fin]
  push_cast
  ring

/-- The actual cyclic Vélu coordinate in the algebraic form immediately
preceding the logarithmic-derivative and Laurent-series calculation. -/
theorem short_velu_x_log_form {K : Type*} [Field K] [DecidableEq K]
    (a b : K) [(shortCurve a b).IsElliptic]
    (point : ((shortCurve a b)⁄K).toAffine.Point) (d : ℕ)
    (order : addOrderOf point = 2 * d + 1) :
    let W := shortCurve a b
    let A := algebraMap K W.FunctionField
    let u : Fin d → K := fun i => Point.xCoord (halfPoint point d i)
    let L : Fin d → W.FunctionField := fun i =>
      (6 * W.genericX ^ 2 + 2 * A a) / (W.genericX - A (u i)) -
        4 * (W.genericX ^ 3 + A a * W.genericX + A b) /
          (W.genericX - A (u i)) ^ 2
    letI := cyclicFintype point d order
    veluX W (AddSubgroup.zmultiples point) =
      ((2 * d + 1 : ℕ) : W.FunctionField) * W.genericX -
        2 * A (∑ i : Fin d, u i) - (∑ i : Fin d, L i) := by
  dsimp only
  rw [short_velu_x_rational_kernel_sum a b point d order]
  simpa only [map_sum] using
    (rational_kernel_sum_log_form
      (algebraMap K (shortCurve a b).FunctionField a)
      (algebraMap K (shortCurve a b).FunctionField b)
      (shortCurve a b).genericX d
      (fun i => algebraMap K (shortCurve a b).FunctionField
        (Point.xCoord (halfPoint point d i)))
      (fun i => genericX_ne_algebraMap (shortCurve a b)
        (Point.xCoord (halfPoint point d i))))

/-- The quotient rule identifies the second logarithmic derivative of
`X-u` over an arbitrary differential field with the rational expression
used above. The point coordinate `u` is constant for the derivation. -/
theorem second_log_derivative_quotient
    {K F : Type*} [Field K] [Field F] [Algebra K F]
    (D : Derivation K F F) (X u : F)
    (constant : D u = 0) (distinct : X ≠ u) :
    D (D X / (X - u)) =
      D (D X) / (X - u) - (D X) ^ 2 / (X - u) ^ 2 := by
  rw [D.leibniz_div]
  simp only [D.map_sub, constant, sub_zero, smul_eq_mul]
  have hsub : X - u ≠ 0 := sub_ne_zero.mpr distinct
  field_simp

/-- Under the short-Weierstrass differential equations, the rational
contribution of a kernel pair is exactly `2(X-u)` minus the genuine second
logarithmic derivative. -/
theorem paired_rational_eq_second_log_derivative
    {K F : Type*} [Field K] [Field F] [Algebra K F]
    (D : Derivation K F F) (a b X u : F)
    (constant : D u = 0) (distinct : X ≠ u)
    (first : (D X) ^ 2 = 4 * (X ^ 3 + a * X + b))
    (second : D (D X) = 6 * X ^ 2 + 2 * a) :
    2 * (3 * u ^ 2 + a) / (X - u) +
        4 * (u ^ 3 + a * u + b) / (X - u) ^ 2 =
      2 * (X - u) - D (D X / (X - u)) := by
  rw [second_log_derivative_quotient D X u constant distinct, first, second]
  exact paired_rational_log_derivative_algebra a b X u distinct

/-- The whole actual Vélu coordinate equals the second logarithmic
derivative sum whenever the derivation obeys the short-Weierstrass
differential equations. Existence and formal-parameter compatibility of
that derivation are separate obligations. -/
theorem short_velu_x_second_derivative_form
    {K : Type*} [Field K] [DecidableEq K]
    (a b : K) [(shortCurve a b).IsElliptic]
    (point : ((shortCurve a b)⁄K).toAffine.Point) (d : ℕ)
    (order : addOrderOf point = 2 * d + 1)
    (D : Derivation K (shortCurve a b).FunctionField
      (shortCurve a b).FunctionField)
    (first : (D (shortCurve a b).genericX) ^ 2 =
      4 * ((shortCurve a b).genericX ^ 3 +
        algebraMap K (shortCurve a b).FunctionField a *
          (shortCurve a b).genericX +
        algebraMap K (shortCurve a b).FunctionField b))
    (second : D (D (shortCurve a b).genericX) =
      6 * (shortCurve a b).genericX ^ 2 +
        2 * algebraMap K (shortCurve a b).FunctionField a) :
    let W := shortCurve a b
    let A := algebraMap K W.FunctionField
    let u : Fin d → K := fun i => Point.xCoord (halfPoint point d i)
    letI := cyclicFintype point d order
    veluX W (AddSubgroup.zmultiples point) =
      ((2 * d + 1 : ℕ) : W.FunctionField) * W.genericX -
        2 * A (∑ i : Fin d, u i) -
        D (∑ i : Fin d, D W.genericX / (W.genericX - A (u i))) := by
  dsimp only
  rw [short_velu_x_log_form a b point d order]
  simp only [map_sum]
  congr 1
  apply Finset.sum_congr rfl
  intro i _
  rw [second_log_derivative_quotient D (shortCurve a b).genericX
    (algebraMap K (shortCurve a b).FunctionField
      (Point.xCoord (halfPoint point d i)))
    (D.map_algebraMap _) (genericX_ne_algebraMap (shortCurve a b)
      (Point.xCoord (halfPoint point d i))), first, second]

/-- The invariant differential gives a canonical derivation on the actual
function field: `d/dω = 2Y · d/dX` for a short Weierstrass model. -/
noncomputable def shortInvariantDerivation
    {K : Type*} [Field K] [DecidableEq K]
    (a b : K) [(shortCurve a b).IsElliptic] :
    Derivation K (shortCurve a b).FunctionField
      (shortCurve a b).FunctionField :=
  (2 * (shortCurve a b).genericY) •
    TauCeti.derivativeOfSeparating
      (transcendental_genericX (shortCurve a b))

theorem shortInvariantDerivation_X
    {K : Type*} [Field K] [DecidableEq K]
    (a b : K) [(shortCurve a b).IsElliptic] :
    shortInvariantDerivation a b (shortCurve a b).genericX =
      2 * (shortCurve a b).genericY := by
  simp [shortInvariantDerivation, Derivation.smul_apply]

theorem shortInvariantDerivation_X_sq
    {K : Type*} [Field K] [DecidableEq K]
    (a b : K) [(shortCurve a b).IsElliptic] :
    (shortInvariantDerivation a b (shortCurve a b).genericX) ^ 2 =
      4 * ((shortCurve a b).genericX ^ 3 +
        algebraMap K (shortCurve a b).FunctionField a *
          (shortCurve a b).genericX +
        algebraMap K (shortCurve a b).FunctionField b) := by
  rw [shortInvariantDerivation_X, ← short_generic_equation a b]
  ring

theorem short_genericY_double_ne_zero
    {K : Type*} [Field K] [DecidableEq K]
    (a b : K) [(shortCurve a b).IsElliptic] :
    2 * (shortCurve a b).genericY ≠ 0 := by
  have h := invariantDifferentialDenom_ne_zero (shortCurve a b)
  have heq : invariantDifferentialDenom (shortCurve a b) =
      2 * (shortCurve a b).genericY := by
    simp only [invariantDifferentialDenom_def]
    change 2 * (shortCurve a b).genericY +
      algebraMap K (shortCurve a b).FunctionField (0 : K) *
        (shortCurve a b).genericX +
      algebraMap K (shortCurve a b).FunctionField (0 : K) = _
    simp
  rw [heq] at h
  exact h

theorem shortInvariantDerivation_Y
    {K : Type*} [Field K] [DecidableEq K]
    (a b : K) [(shortCurve a b).IsElliptic] :
    shortInvariantDerivation a b (shortCurve a b).genericY =
      3 * (shortCurve a b).genericX ^ 2 +
        algebraMap K (shortCurve a b).FunctionField a := by
  let W := shortCurve a b
  let D := shortInvariantDerivation a b
  let X := W.genericX
  let Y := W.genericY
  let A := algebraMap K W.FunctionField a
  let B := algebraMap K W.FunctionField b
  have heq : Y ^ 2 = X ^ 3 + A * X + B := short_generic_equation a b
  have hderiv := congrArg D heq
  have hA : D A = 0 := D.map_algebraMap a
  have hB : D B = 0 := D.map_algebraMap b
  simp only [map_add, D.leibniz_pow, D.leibniz, hA, hB,
    smul_eq_mul] at hderiv
  have hX : D X = 2 * Y := shortInvariantDerivation_X a b
  have hY : 2 * Y ≠ 0 := short_genericY_double_ne_zero a b
  have hmul : (2 * Y) * (D Y) = (2 * Y) * (3 * X ^ 2 + A) := by
    rw [hX] at hderiv
    linear_combination hderiv
  exact mul_left_cancel₀ hY hmul

theorem shortInvariantDerivation_second_X
    {K : Type*} [Field K] [DecidableEq K]
    (a b : K) [(shortCurve a b).IsElliptic] :
    shortInvariantDerivation a b
      (shortInvariantDerivation a b (shortCurve a b).genericX) =
      6 * (shortCurve a b).genericX ^ 2 +
        2 * algebraMap K (shortCurve a b).FunctionField a := by
  let D := shortInvariantDerivation a b
  let X := (shortCurve a b).genericX
  let Y := (shortCurve a b).genericY
  have htwo : D (2 : (shortCurve a b).FunctionField) = 0 := by
    simpa only [map_ofNat] using (D.map_algebraMap (2 : K))
  change D (D X) = _
  rw [shortInvariantDerivation_X]
  rw [D.leibniz, htwo]
  simp only [smul_eq_mul]
  rw [shortInvariantDerivation_Y]
  ring

/-- The actual Vélu quotient has Schoof's differential-logarithmic
expression, with the required derivation constructed from the curve rather
than supplied as a hypothesis. -/
theorem short_velu_x_canonical_second_derivative_form
    {K : Type*} [Field K] [DecidableEq K]
    (a b : K) [(shortCurve a b).IsElliptic]
    (point : ((shortCurve a b)⁄K).toAffine.Point) (d : ℕ)
    (order : addOrderOf point = 2 * d + 1) :
    let W := shortCurve a b
    let A := algebraMap K W.FunctionField
    let u : Fin d → K := fun i => Point.xCoord (halfPoint point d i)
    let D := shortInvariantDerivation a b
    letI := cyclicFintype point d order
    veluX W (AddSubgroup.zmultiples point) =
      ((2 * d + 1 : ℕ) : W.FunctionField) * W.genericX -
        2 * A (∑ i : Fin d, u i) -
        D (∑ i : Fin d, D W.genericX / (W.genericX - A (u i))) := by
  exact short_velu_x_second_derivative_form a b point d order
    (shortInvariantDerivation a b)
    (shortInvariantDerivation_X_sq a b)
    (shortInvariantDerivation_second_X a b)

/-- A finite kernel polynomial has the expected rational logarithmic
derivative wherever its factors are nonzero. This is the algebraic bridge
from the distinct x-coordinates to a single polynomial. -/
theorem finite_kernel_log_derivative
    {F ι : Type*} [Field F] [DecidableEq ι]
    (s : Finset ι) (u : ι → F) (x : F)
    (distinct : ∀ i ∈ s, x ≠ u i) :
    (Polynomial.derivative
      (s.prod fun i => Polynomial.X - Polynomial.C (u i))).eval x /
      (s.prod fun i => Polynomial.X - Polynomial.C (u i)).eval x =
      s.sum fun i => (x - u i)⁻¹ := by
  classical
  induction s using Finset.induction_on with
  | empty => simp
  | @insert i s hi ih =>
    have hxi : x - u i ≠ 0 := sub_ne_zero.mpr (distinct i (Finset.mem_insert_self ..))
    have hs : ∀ j ∈ s, x ≠ u j := by
      intro j hj
      exact distinct j (Finset.mem_insert_of_mem hj)
    have hp : (s.prod fun j => Polynomial.X - Polynomial.C (u j)).eval x ≠ 0 := by
      rw [Polynomial.eval_prod]
      exact Finset.prod_ne_zero_iff.mpr (by
        intro j hj
        simpa using sub_ne_zero.mpr (hs j hj))
    simp only [Finset.prod_insert hi, Finset.sum_insert hi,
      Polynomial.derivative_mul, Polynomial.eval_add,
      Polynomial.eval_mul, Polynomial.derivative_X_sub_C,
      one_mul, Polynomial.eval_sub,
      Polynomial.eval_X, Polynomial.eval_C]
    rw [← ih hs]
    field_simp

/-- Specialization of the finite product rule to the actual cyclic
x-kernel, after mapping its coefficients into the curve function field. -/
theorem cyclic_kernel_log_derivative
    {K : Type*} [Field K] [DecidableEq K]
    (a b : K) [(shortCurve a b).IsElliptic]
    (point : ((shortCurve a b)⁄K).toAffine.Point) (d : ℕ) :
    let W := shortCurve a b
    let A := algebraMap K W.FunctionField
    let kernel := (cyclicKernel Point.xCoord point d).map A
    kernel.derivative.eval W.genericX / kernel.eval W.genericX =
      ∑ i : Fin d,
        (W.genericX - A (Point.xCoord (halfPoint point d i)))⁻¹ := by
  dsimp only
  have hpoly :
      (cyclicKernel Point.xCoord point d).map
          (algebraMap K (shortCurve a b).FunctionField) =
        ∏ i : Fin d,
          (Polynomial.X - Polynomial.C
            (algebraMap K (shortCurve a b).FunctionField
              (Point.xCoord (halfPoint point d i)))) := by
    simp only [cyclicKernel, Polynomial.map_prod, Polynomial.map_sub,
      Polynomial.map_X, Polynomial.map_C]
  rw [hpoly]
  exact finite_kernel_log_derivative Finset.univ
    (fun i : Fin d => algebraMap K (shortCurve a b).FunctionField
      (Point.xCoord (halfPoint point d i)))
    (shortCurve a b).genericX
    (by
      intro i _
      exact genericX_ne_algebraMap (shortCurve a b)
        (Point.xCoord (halfPoint point d i)))

/-- Schoof's finite cyclic Vélu pullback, now written with the derivative
of the actual x-kernel polynomial rather than a sum over its roots. The
remaining host bridge is the Laurent expansion of this identity and the
identification of the eta-derived target coefficients. -/
theorem short_velu_x_kernel_polynomial_form
    {K : Type*} [Field K] [DecidableEq K]
    (a b : K) [(shortCurve a b).IsElliptic]
    (point : ((shortCurve a b)⁄K).toAffine.Point) (d : ℕ)
    (order : addOrderOf point = 2 * d + 1) :
    let W := shortCurve a b
    let A := algebraMap K W.FunctionField
    let u : Fin d → K := fun i => Point.xCoord (halfPoint point d i)
    let D := shortInvariantDerivation a b
    let kernel := (cyclicKernel Point.xCoord point d).map A
    letI := cyclicFintype point d order
    veluX W (AddSubgroup.zmultiples point) =
      ((2 * d + 1 : ℕ) : W.FunctionField) * W.genericX -
        2 * A (∑ i : Fin d, u i) -
        D (D W.genericX *
          (kernel.derivative.eval W.genericX / kernel.eval W.genericX)) := by
  dsimp only
  rw [short_velu_x_canonical_second_derivative_form a b point d order]
  have hlog := cyclic_kernel_log_derivative a b point d
  rw [hlog]
  rw [Finset.mul_sum]
  simp only [div_eq_mul_inv]

end Cryptopals.SEAElkiesVeluPair
