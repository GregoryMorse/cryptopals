import QuadraticTwistCount
import SchoofTraceCRT
import Mathlib.Algebra.CharP.Frobenius
import Mathlib.FieldTheory.Finite.Basic

open Cryptopals.QuadraticTwistCount
namespace Cryptopals.SchoofFrobeniusPoint

/-- A short Weierstrass curve over the integers, so its reduction in any
    prime-characteristic field has coefficients fixed by Frobenius. -/
def integerCurve (a b : ℤ) : WeierstrassCurve.Affine ℤ :=
  ⟨0, 0, 0, a, b⟩

/-- The group Frobenius on a curve obtained by reducing integer coefficients. -/
noncomputable def curveFrobenius (a b : ℤ)
    {K : Type*} [Field K] [DecidableEq K]
    (p : ℕ) [CharP K p] [Fact (Nat.Prime p)] :
    ((integerCurve a b).baseChange K).Point →+
      ((integerCurve a b).baseChange K).Point :=
  WeierstrassCurve.Affine.Point.map ((frobenius K p).toIntAlgHom)

theorem curveFrobenius_injective (a b : ℤ)
    {K : Type*} [Field K] [DecidableEq K]
    (p : ℕ) [CharP K p] [Fact (Nat.Prime p)] :
    Function.Injective (curveFrobenius (K := K) a b p) := by
  exact WeierstrassCurve.Affine.Point.map_injective
    ((frobenius K p).toIntAlgHom)

theorem curveFrobenius_add (a b : ℤ)
    {K : Type*} [Field K] [DecidableEq K]
    (p : ℕ) [CharP K p] [Fact (Nat.Prime p)]
    (left right : ((integerCurve a b).baseChange K).Point) :
    curveFrobenius (K := K) a b p (left + right) =
      curveFrobenius (K := K) a b p left +
        curveFrobenius (K := K) a b p right := by
  exact map_add (curveFrobenius (K := K) a b p) left right

theorem curveFrobenius_zero (a b : ℤ)
    {K : Type*} [Field K] [DecidableEq K]
    (p : ℕ) [CharP K p] [Fact (Nat.Prime p)] :
    curveFrobenius (K := K) a b p 0 = 0 := by
  exact map_zero (curveFrobenius (K := K) a b p)

/-- On the actual prime-field curve, coordinate-power Frobenius fixes
    every rational point. This is the rational-point half of the geometric
    fixed-point interpretation used by Schoof. -/
theorem curveFrobenius_prime_field_identity (a b : ℤ)
    (p : ℕ) [Fact (Nat.Prime p)]
    (point : ((integerCurve a b).baseChange (ZMod p)).Point) :
    curveFrobenius (K := ZMod p) a b p point = point := by
  change WeierstrassCurve.Affine.Point.map
    ((frobenius (ZMod p) p).toIntAlgHom) point = point
  rw [ZMod.frobenius_zmod p]
  exact WeierstrassCurve.Affine.Point.map_id point

/-- On a finite point this group homomorphism raises both coordinates to
    the field characteristic. -/
theorem curveFrobenius_some (a b : ℤ)
    {K : Type*} [Field K] [DecidableEq K]
    (p : ℕ) [CharP K p] [Fact (Nat.Prime p)]
    (x y : K) (h : ((integerCurve a b).baseChange K).Nonsingular x y) :
    ∃ h' : ((integerCurve a b).baseChange K).Nonsingular (x ^ p) (y ^ p),
      curveFrobenius (K := K) a b p
        (WeierstrassCurve.Affine.Point.some x y h) =
        WeierstrassCurve.Affine.Point.some (x ^ p) (y ^ p) h' := by
  have mapped := WeierstrassCurve.Affine.Point.map_some
    ((frobenius K p).toIntAlgHom) h
  let f := (frobenius K p).toIntAlgHom
  have h' := ((integerCurve a b).baseChange_nonsingular
    f.injective x y).mpr h
  refine ⟨by simpa [f, RingHom.toIntAlgHom_apply, frobenius_def] using h', ?_⟩
  simpa [curveFrobenius, RingHom.toIntAlgHom_apply, frobenius_def] using mapped

/-- The host's second coordinate-power step represents Frobenius squared. -/
theorem curveFrobenius_twice_some (a b : ℤ)
    {K : Type*} [Field K] [DecidableEq K]
    (p : ℕ) [CharP K p] [Fact (Nat.Prime p)]
    (x y : K) (h : ((integerCurve a b).baseChange K).Nonsingular x y) :
    ∃ h'' : ((integerCurve a b).baseChange K).Nonsingular
        ((x ^ p) ^ p) ((y ^ p) ^ p),
      curveFrobenius (K := K) a b p
        (curveFrobenius (K := K) a b p
          (WeierstrassCurve.Affine.Point.some x y h)) =
        WeierstrassCurve.Affine.Point.some ((x ^ p) ^ p) ((y ^ p) ^ p) h'' := by
  obtain ⟨firstProof, first⟩ :=
    curveFrobenius_some (K := K) a b p x y h
  obtain ⟨secondProof, second⟩ :=
    curveFrobenius_some (K := K) a b p (x ^ p) (y ^ p) firstProof
  refine ⟨secondProof, ?_⟩
  rw [first, second]

/-- The integer model reduces to the same short curve used by the existing
    Mathlib point-count certificates. -/
theorem integerCurve_baseChange (a b : ℤ) {K : Type*}
    [Field K] :
    (integerCurve a b).baseChange K =
      shortCurve (a : K) (b : K) := by
  ext <;> simp [WeierstrassCurve.baseChange, integerCurve, shortCurve]

/-- Equality of the integer-reduced curve with its short model transports
    points and their group operation without changing the curve. -/
private noncomputable def pointEquivOfEq
    {K : Type*} [Field K] [DecidableEq K]
    {W V : WeierstrassCurve.Affine K} (same : W = V) :
    W.Point ≃+ V.Point := by
  cases same
  exact AddEquiv.refl _

private theorem pointEquivOfEq_some
    {K : Type*} [Field K] [DecidableEq K]
    {W V : WeierstrassCurve.Affine K} (same : W = V)
    (x y : K) (h : W.Nonsingular x y) :
    ∃ h' : V.Nonsingular x y,
      pointEquivOfEq same (WeierstrassCurve.Affine.Point.some x y h) =
        WeierstrassCurve.Affine.Point.some x y h' := by
  cases same
  exact ⟨h, rfl⟩

private theorem pointEquivOfEq_symm_some
    {K : Type*} [Field K] [DecidableEq K]
    {W V : WeierstrassCurve.Affine K} (same : W = V)
    (x y : K) (h : V.Nonsingular x y) :
    ∃ h' : W.Nonsingular x y,
      (pointEquivOfEq same).symm
        (WeierstrassCurve.Affine.Point.some x y h) =
        WeierstrassCurve.Affine.Point.some x y h' := by
  cases same
  exact ⟨h, rfl⟩

noncomputable def shortCurvePointEquiv (a b : ℤ)
    {K : Type*} [Field K] [DecidableEq K] :
    ((integerCurve a b).baseChange K).Point ≃+
      (shortCurve (a : K) (b : K)).Point :=
  pointEquivOfEq (integerCurve_baseChange a b)

theorem shortCurvePointEquiv_some (a b : ℤ)
    {K : Type*} [Field K] [DecidableEq K]
    (x y : K)
    (h : ((integerCurve a b).baseChange K).Nonsingular x y) :
    ∃ h' : (shortCurve (a : K) (b : K)).Nonsingular x y,
      shortCurvePointEquiv (K := K) a b
        (WeierstrassCurve.Affine.Point.some x y h) =
        WeierstrassCurve.Affine.Point.some x y h' := by
  exact pointEquivOfEq_some (integerCurve_baseChange a b) x y h

theorem shortCurvePointEquiv_symm_some (a b : ℤ)
    {K : Type*} [Field K] [DecidableEq K]
    (x y : K)
    (h : (shortCurve (a : K) (b : K)).Nonsingular x y) :
    ∃ h' : ((integerCurve a b).baseChange K).Nonsingular x y,
      (shortCurvePointEquiv (K := K) a b).symm
        (WeierstrassCurve.Affine.Point.some x y h) =
        WeierstrassCurve.Affine.Point.some x y h' := by
  exact pointEquivOfEq_symm_some (integerCurve_baseChange a b) x y h

/-- Frobenius expressed on the same short-curve point type as the certified
    Jacobian implementation. -/
noncomputable def shortCurveFrobenius (a b : ℤ)
    {K : Type*} [Field K] [DecidableEq K]
    (p : ℕ) [CharP K p] [Fact (Nat.Prime p)] :
    (shortCurve (a : K) (b : K)).Point →+
      (shortCurve (a : K) (b : K)).Point :=
  ((shortCurvePointEquiv (K := K) a b).toAddMonoidHom).comp
    ((curveFrobenius (K := K) a b p).comp
      (shortCurvePointEquiv (K := K) a b).symm.toAddMonoidHom)

theorem shortCurveFrobenius_injective (a b : ℤ)
    {K : Type*} [Field K] [DecidableEq K]
    (p : ℕ) [CharP K p] [Fact (Nat.Prime p)] :
    Function.Injective (shortCurveFrobenius (K := K) a b p) := by
  intro left right equal
  have mapped := (shortCurvePointEquiv (K := K) a b).injective equal
  have source := (curveFrobenius_injective (K := K) a b p) mapped
  exact (shortCurvePointEquiv (K := K) a b).symm.injective source

/-- The same rational-point fixedness holds on the short-curve type used
    by the point-count certificate and the Schoof torsion bridge. -/
theorem shortCurveFrobenius_prime_field_identity (a b : ℤ)
    (p : ℕ) [Fact (Nat.Prime p)]
    (point : (shortCurve (a : ZMod p) (b : ZMod p)).Point) :
    shortCurveFrobenius (K := ZMod p) a b p point = point := by
  change (shortCurvePointEquiv (K := ZMod p) a b)
    (curveFrobenius (K := ZMod p) a b p
      ((shortCurvePointEquiv (K := ZMod p) a b).symm point)) = point
  rw [curveFrobenius_prime_field_identity]
  exact (shortCurvePointEquiv (K := ZMod p) a b).apply_symm_apply point

/-- On the certified short curve, the concrete Frobenius map is exactly the
    coordinate-power step performed by the Schoof hosts. -/
theorem shortCurveFrobenius_some (a b : ℤ)
    {K : Type*} [Field K] [DecidableEq K]
    (p : ℕ) [CharP K p] [Fact (Nat.Prime p)]
    (x y : K) (h : (shortCurve (a : K) (b : K)).Nonsingular x y) :
    ∃ h' : (shortCurve (a : K) (b : K)).Nonsingular (x ^ p) (y ^ p),
      shortCurveFrobenius (K := K) a b p
        (WeierstrassCurve.Affine.Point.some x y h) =
        WeierstrassCurve.Affine.Point.some (x ^ p) (y ^ p) h' := by
  obtain ⟨sourceH, sourceEq⟩ := shortCurvePointEquiv_symm_some
    (K := K) a b x y h
  obtain ⟨poweredH, poweredEq⟩ := curveFrobenius_some
    (K := K) a b p x y sourceH
  obtain ⟨targetH, targetEq⟩ := shortCurvePointEquiv_some
    (K := K) a b (x ^ p) (y ^ p) poweredH
  refine ⟨targetH, ?_⟩
  change (shortCurvePointEquiv (K := K) a b)
    (curveFrobenius (K := K) a b p
      ((shortCurvePointEquiv (K := K) a b).symm
        (WeierstrassCurve.Affine.Point.some x y h))) = _
  rw [sourceEq, poweredEq, targetEq]

/-- A finite geometric point is fixed by coordinate-power Frobenius
    exactly when both coordinates belong to the prime subfield. -/
theorem shortCurveFrobenius_some_fixed_iff (a b : ℤ)
    {K : Type*} [Field K] [DecidableEq K]
    (p : ℕ) [CharP K p] [Fact (Nat.Prime p)]
    (x y : K) (h : (shortCurve (a : K) (b : K)).Nonsingular x y) :
    shortCurveFrobenius (K := K) a b p
      (WeierstrassCurve.Affine.Point.some x y h) =
        WeierstrassCurve.Affine.Point.some x y h ↔
      x ∈ (⊥ : Subfield K) ∧ y ∈ (⊥ : Subfield K) := by
  obtain ⟨poweredH, mapped⟩ :=
    shortCurveFrobenius_some (K := K) a b p x y h
  rw [mapped]
  constructor
  · intro fixed
    have coordinates := WeierstrassCurve.Affine.Point.some.inj fixed
    exact ⟨(Subfield.mem_bot_iff_pow_eq_self K p).2 coordinates.1,
      (Subfield.mem_bot_iff_pow_eq_self K p).2 coordinates.2⟩
  · rintro ⟨rationalX, rationalY⟩
    have poweredX : x ^ p = x :=
      (Subfield.mem_bot_iff_pow_eq_self K p).1 rationalX
    have poweredY : y ^ p = y :=
      (Subfield.mem_bot_iff_pow_eq_self K p).1 rationalY
    simp [poweredX, poweredY]

/-- Fixed field elements are exactly images of the actual base field,
    not merely abstract members of an unnamed prime subfield. -/
theorem frobenius_fixed_iff_zmod_cast
    {K : Type*} [Field K]
    (p : ℕ) [CharP K p] [Fact (Nat.Prime p)] (x : K) :
    x ^ p = x ↔ ∃ value : ZMod p,
      (ZMod.castHom (m := p) dvd_rfl K) value = x := by
  rw [← (Subfield.mem_bot_iff_pow_eq_self K p)]
  rw [← ZMod.fieldRange_castHom_eq_bot p]
  exact (RingHom.mem_fieldRange
      (f := ZMod.castHom (m := p) dvd_rfl K) (y := x))

/-- Thus every finite Frobenius-fixed curve point has two concrete
    `ZMod p` coordinates, and conversely every such pair is fixed. The
    curve equation's descent to `ZMod p` is the next step toward counting
    these fixed points as the rational curve points. -/
theorem shortCurveFrobenius_some_fixed_iff_zmod_coordinates (a b : ℤ)
    {K : Type*} [Field K] [DecidableEq K]
    (p : ℕ) [CharP K p] [Fact (Nat.Prime p)]
    (x y : K) (h : (shortCurve (a : K) (b : K)).Nonsingular x y) :
    shortCurveFrobenius (K := K) a b p
      (WeierstrassCurve.Affine.Point.some x y h) =
        WeierstrassCurve.Affine.Point.some x y h ↔
      ∃ x₀ y₀ : ZMod p,
        (ZMod.castHom (m := p) dvd_rfl K) x₀ = x ∧
          (ZMod.castHom (m := p) dvd_rfl K) y₀ = y := by
  rw [shortCurveFrobenius_some_fixed_iff]
  constructor
  · rintro ⟨rationalX, rationalY⟩
    obtain ⟨x₀, hx⟩ := (frobenius_fixed_iff_zmod_cast p x).mp
      ((Subfield.mem_bot_iff_pow_eq_self K p).mp rationalX)
    obtain ⟨y₀, hy⟩ := (frobenius_fixed_iff_zmod_cast p y).mp
      ((Subfield.mem_bot_iff_pow_eq_self K p).mp rationalY)
    exact ⟨x₀, y₀, hx, hy⟩
  · rintro ⟨x₀, y₀, hx, hy⟩
    exact ⟨(Subfield.mem_bot_iff_pow_eq_self K p).mpr
        ((frobenius_fixed_iff_zmod_cast p x).mpr ⟨x₀, hx⟩),
      (Subfield.mem_bot_iff_pow_eq_self K p).mpr
        ((frobenius_fixed_iff_zmod_cast p y).mpr ⟨y₀, hy⟩)⟩

/-- The nonsingular curve equation descends along the injective prime-field
    embedding. A Frobenius-fixed pair of coordinates therefore gives a
    genuine base-field curve point, not just two unrelated field elements. -/
theorem shortCurve_nonsingular_descends_zmod (a b : ℤ)
    {K : Type*} [Field K]
    (p : ℕ) [CharP K p] [Fact (Nat.Prime p)]
    (x₀ y₀ : ZMod p)
    (h : (shortCurve (a : K) (b : K)).Nonsingular
      ((ZMod.castHom (m := p) dvd_rfl K) x₀)
      ((ZMod.castHom (m := p) dvd_rfl K) y₀)) :
    (shortCurve (a : ZMod p) (b : ZMod p)).Nonsingular x₀ y₀ := by
  let f : ZMod p →ₐ[ℤ] K :=
    (ZMod.castHom (m := p) dvd_rfl K).toIntAlgHom
  have mapped : ((integerCurve a b).baseChange K).Nonsingular
      (f x₀) (f y₀) := by
    simpa [f, integerCurve_baseChange] using h
  have descended :=
    ((integerCurve a b).baseChange_nonsingular f.injective x₀ y₀).mp
      mapped
  simpa [integerCurve_baseChange] using descended

/-- Every finite fixed point of geometric Frobenius is the image of a
    nonsingular point on the actual `ZMod p` curve. -/
theorem shortCurveFrobenius_fixed_some_has_base_point (a b : ℤ)
    {K : Type*} [Field K] [DecidableEq K]
    (p : ℕ) [CharP K p] [Fact (Nat.Prime p)]
    (x y : K) (h : (shortCurve (a : K) (b : K)).Nonsingular x y)
    (fixed : shortCurveFrobenius (K := K) a b p
      (WeierstrassCurve.Affine.Point.some x y h) =
        WeierstrassCurve.Affine.Point.some x y h) :
    ∃ x₀ y₀ : ZMod p,
      (shortCurve (a : ZMod p) (b : ZMod p)).Nonsingular x₀ y₀ ∧
      (ZMod.castHom (m := p) dvd_rfl K) x₀ = x ∧
      (ZMod.castHom (m := p) dvd_rfl K) y₀ = y := by
  obtain ⟨x₀, y₀, hx, hy⟩ :=
    (shortCurveFrobenius_some_fixed_iff_zmod_coordinates
      (K := K) a b p x y h).mp fixed
  have mapped : (shortCurve (a : K) (b : K)).Nonsingular
      ((ZMod.castHom (m := p) dvd_rfl K) x₀)
      ((ZMod.castHom (m := p) dvd_rfl K) y₀) := by
    simpa only [hx, hy] using h
  exact ⟨x₀, y₀,
    shortCurve_nonsingular_descends_zmod a b p x₀ y₀ mapped,
    hx, hy⟩

/-- Conversely, base-field points lift to geometric points fixed by the
    coordinate-power Frobenius. -/
theorem shortCurveFrobenius_base_some_fixed (a b : ℤ)
    {K : Type*} [Field K] [DecidableEq K]
    (p : ℕ) [CharP K p] [Fact (Nat.Prime p)]
    (x₀ y₀ : ZMod p)
    (h₀ : (shortCurve (a : ZMod p) (b : ZMod p)).Nonsingular x₀ y₀) :
    ∃ h : (shortCurve (a : K) (b : K)).Nonsingular
        ((ZMod.castHom (m := p) dvd_rfl K) x₀)
        ((ZMod.castHom (m := p) dvd_rfl K) y₀),
      shortCurveFrobenius (K := K) a b p
        (WeierstrassCurve.Affine.Point.some _ _ h) =
          WeierstrassCurve.Affine.Point.some _ _ h := by
  let f : ZMod p →ₐ[ℤ] K :=
    (ZMod.castHom (m := p) dvd_rfl K).toIntAlgHom
  have base : ((integerCurve a b).baseChange (ZMod p)).Nonsingular
      x₀ y₀ := by
    simpa [integerCurve_baseChange] using h₀
  have mapped :=
    ((integerCurve a b).baseChange_nonsingular f.injective x₀ y₀).mpr
      base
  have h : (shortCurve (a : K) (b : K)).Nonsingular
      ((ZMod.castHom (m := p) dvd_rfl K) x₀)
      ((ZMod.castHom (m := p) dvd_rfl K) y₀) := by
    simpa [f, integerCurve_baseChange] using mapped
  refine ⟨h, ?_⟩
  exact (shortCurveFrobenius_some_fixed_iff_zmod_coordinates
    (K := K) a b p _ _ h).mpr ⟨x₀, y₀, rfl, rfl⟩

/-- The injective base-change map from prime-field curve points into the
    characteristic-`p` geometric curve. -/
noncomputable def shortCurvePrimeLift (a b : ℤ)
    {K : Type*} [Field K] [DecidableEq K]
    (p : ℕ) [CharP K p] [Fact (Nat.Prime p)] :
    (shortCurve (a : ZMod p) (b : ZMod p)).Point →
      (shortCurve (a : K) (b : K)).Point := by
  let f : ZMod p →ₐ[ℤ] K :=
    (ZMod.castHom (m := p) dvd_rfl K).toIntAlgHom
  exact fun point => (shortCurvePointEquiv (K := K) a b)
    (WeierstrassCurve.Affine.Point.map f
      ((shortCurvePointEquiv (K := ZMod p) a b).symm point))

theorem shortCurvePrimeLift_injective (a b : ℤ)
    {K : Type*} [Field K] [DecidableEq K]
    (p : ℕ) [CharP K p] [Fact (Nat.Prime p)] :
    Function.Injective (shortCurvePrimeLift (K := K) a b p) := by
  intro left right equal
  let f : ZMod p →ₐ[ℤ] K :=
    (ZMod.castHom (m := p) dvd_rfl K).toIntAlgHom
  have mapped := (shortCurvePointEquiv (K := K) a b).injective equal
  have source := WeierstrassCurve.Affine.Point.map_injective
    (f := f) mapped
  exact (shortCurvePointEquiv (K := ZMod p) a b).symm.injective source

theorem shortCurvePrimeLift_some (a b : ℤ)
    {K : Type*} [Field K] [DecidableEq K]
    (p : ℕ) [CharP K p] [Fact (Nat.Prime p)]
    (x₀ y₀ : ZMod p)
    (h₀ : (shortCurve (a : ZMod p) (b : ZMod p)).Nonsingular x₀ y₀) :
    ∃ h : (shortCurve (a : K) (b : K)).Nonsingular
        ((ZMod.castHom (m := p) dvd_rfl K) x₀)
        ((ZMod.castHom (m := p) dvd_rfl K) y₀),
      shortCurvePrimeLift (K := K) a b p
        (WeierstrassCurve.Affine.Point.some x₀ y₀ h₀) =
          WeierstrassCurve.Affine.Point.some _ _ h := by
  let f : ZMod p →ₐ[ℤ] K :=
    (ZMod.castHom (m := p) dvd_rfl K).toIntAlgHom
  obtain ⟨sourceH, sourceEq⟩ :=
    shortCurvePointEquiv_symm_some (K := ZMod p) a b x₀ y₀ h₀
  have mappedH : ((integerCurve a b).baseChange K).Nonsingular
      (f x₀) (f y₀) :=
    ((integerCurve a b).baseChange_nonsingular f.injective x₀ y₀).mpr
      sourceH
  obtain ⟨targetH, targetEq⟩ :=
    shortCurvePointEquiv_some (K := K) a b (f x₀) (f y₀) mappedH
  refine ⟨by simpa [f] using targetH, ?_⟩
  change (shortCurvePointEquiv (K := K) a b)
    (WeierstrassCurve.Affine.Point.map f
      ((shortCurvePointEquiv (K := ZMod p) a b).symm
        (WeierstrassCurve.Affine.Point.some x₀ y₀ h₀))) = _
  rw [sourceEq, WeierstrassCurve.Affine.Point.map_some, targetEq]
  simp [f]

theorem shortCurvePrimeLift_zero (a b : ℤ)
    {K : Type*} [Field K] [DecidableEq K]
    (p : ℕ) [CharP K p] [Fact (Nat.Prime p)] :
    shortCurvePrimeLift (K := K) a b p 0 = 0 := by
  simp [shortCurvePrimeLift]

theorem shortCurvePrimeLift_nsmul (a b : ℤ)
    {K : Type*} [Field K] [DecidableEq K]
    (p : ℕ) [CharP K p] [Fact (Nat.Prime p)]
    (n : ℕ)
    (point : (shortCurve (a : ZMod p) (b : ZMod p)).Point) :
    shortCurvePrimeLift (K := K) a b p (n • point) =
      n • shortCurvePrimeLift (K := K) a b p point := by
  unfold shortCurvePrimeLift
  simp only [map_nsmul]

theorem shortCurvePrimeLift_fixed (a b : ℤ)
    {K : Type*} [Field K] [DecidableEq K]
    (p : ℕ) [CharP K p] [Fact (Nat.Prime p)]
    (point : (shortCurve (a : ZMod p) (b : ZMod p)).Point) :
    shortCurveFrobenius (K := K) a b p
      (shortCurvePrimeLift (K := K) a b p point) =
        shortCurvePrimeLift (K := K) a b p point := by
  cases point with
  | zero =>
      change shortCurveFrobenius (K := K) a b p
        (shortCurvePrimeLift (K := K) a b p 0) =
          shortCurvePrimeLift (K := K) a b p 0
      rw [shortCurvePrimeLift_zero]
      exact map_zero (shortCurveFrobenius (K := K) a b p)
  | some x y h =>
      obtain ⟨mappedH, mapped⟩ :=
        shortCurvePrimeLift_some (K := K) a b p x y h
      rw [mapped]
      exact (shortCurveFrobenius_some_fixed_iff_zmod_coordinates
        (K := K) a b p _ _ mappedH).mpr
          ⟨x, y, rfl, rfl⟩

theorem shortCurvePrimeLift_surjective_fixed (a b : ℤ)
    {K : Type*} [Field K] [DecidableEq K]
    (p : ℕ) [CharP K p] [Fact (Nat.Prime p)]
    (point : (shortCurve (a : K) (b : K)).Point)
    (fixed : shortCurveFrobenius (K := K) a b p point = point) :
    ∃ basePoint : (shortCurve (a : ZMod p) (b : ZMod p)).Point,
      shortCurvePrimeLift (K := K) a b p basePoint = point := by
  cases point with
  | zero =>
      refine ⟨0, ?_⟩
      exact shortCurvePrimeLift_zero a b p
  | some x y h =>
      obtain ⟨x₀, y₀, h₀, hx, hy⟩ :=
        shortCurveFrobenius_fixed_some_has_base_point
          (K := K) a b p x y h fixed
      refine ⟨WeierstrassCurve.Affine.Point.some x₀ y₀ h₀, ?_⟩
      obtain ⟨mappedH, mapped⟩ :=
        shortCurvePrimeLift_some (K := K) a b p x₀ y₀ h₀
      rw [mapped]
      simp [hx, hy]

/-- A nonzero geometric auxiliary-prime torsion point fixed by Frobenius
    descends to a rational point, so the prime divides the curve order. -/
theorem auxiliary_prime_dvd_card_of_fixed_torsion (a b : ℤ)
    {K : Type*} [Field K] [DecidableEq K]
    (p ell : ℕ) [CharP K p] [Fact p.Prime] [Fact ell.Prime]
    (point : (shortCurve (a : K) (b : K)).Point)
    (nonzero : point ≠ 0)
    (torsion : ell • point = 0)
    (fixed : shortCurveFrobenius (K := K) a b p point = point) :
    ell ∣ Nat.card (shortCurve (a : ZMod p) (b : ZMod p)).Point := by
  obtain ⟨base, lifted⟩ :=
    shortCurvePrimeLift_surjective_fixed (K := K) a b p point fixed
  have baseNonzero : base ≠ 0 := by
    intro zero
    apply nonzero
    rw [← lifted, zero, shortCurvePrimeLift_zero]
  have baseTorsion : ell • base = 0 := by
    apply shortCurvePrimeLift_injective (K := K) a b p
    rw [shortCurvePrimeLift_nsmul, lifted, torsion,
      shortCurvePrimeLift_zero]
  have order : addOrderOf base = ell :=
    addOrderOf_eq_prime baseTorsion baseNonzero
  rw [← order]
  exact addOrderOf_dvd_natCard base

/-- Prime-field curve points are exactly the geometric Frobenius-fixed
    points, including the point at infinity. -/
noncomputable def shortCurvePrimeFixedEquiv (a b : ℤ)
    {K : Type*} [Field K] [DecidableEq K]
    (p : ℕ) [CharP K p] [Fact (Nat.Prime p)] :
    (shortCurve (a : ZMod p) (b : ZMod p)).Point ≃
      {point : (shortCurve (a : K) (b : K)).Point //
        shortCurveFrobenius (K := K) a b p point = point} :=
  Equiv.ofBijective
    (fun point => ⟨shortCurvePrimeLift (K := K) a b p point,
      shortCurvePrimeLift_fixed (K := K) a b p point⟩)
    ⟨by
      intro left right equal
      apply shortCurvePrimeLift_injective (K := K) a b p
      exact congrArg Subtype.val equal,
     by
      intro target
      obtain ⟨source, equal⟩ :=
        shortCurvePrimeLift_surjective_fixed (K := K) a b p
          target.val target.property
      refine ⟨source, ?_⟩
      apply Subtype.ext
      exact equal⟩

/-- The geometric fixed-point set has precisely the rational curve's
    cardinality. This leaves only the endomorphism-degree/determinant
    theorem to connect it to the matrix identity used by Schoof. -/
theorem shortCurveFrobenius_fixed_card (a b : ℤ)
    {K : Type*} [Field K] [DecidableEq K]
    (p : ℕ) [CharP K p] [Fact (Nat.Prime p)] :
    Nat.card {point : (shortCurve (a : K) (b : K)).Point //
      shortCurveFrobenius (K := K) a b p point = point} =
      Nat.card (shortCurve (a : ZMod p) (b : ZMod p)).Point := by
  exact Nat.card_congr (shortCurvePrimeFixedEquiv (K := K) a b p).symm

/-- Frobenius preserves the exact order of every point in the reduced curve. -/
theorem curveFrobenius_addOrderOf (a b : ℤ)
    {K : Type*} [Field K] [DecidableEq K]
    (p : ℕ) [CharP K p] [Fact (Nat.Prime p)]
    (point : ((integerCurve a b).baseChange K).Point) :
    addOrderOf (curveFrobenius (K := K) a b p point) =
      addOrderOf point := by
  exact SchoofTraceCRT.add_order_preserved_by_injective_map
    (curveFrobenius (K := K) a b p)
    (curveFrobenius_injective (K := K) a b p) point

end Cryptopals.SchoofFrobeniusPoint
