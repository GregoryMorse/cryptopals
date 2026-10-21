import SchoofFrobeniusMatrix
import Mathlib.GroupTheory.Perm.Cycle.Type

/-! A finite-group part of the geometric fixed-point bridge.
    This identifies precisely when an auxiliary prime divides the number
    of fixed points of an endomorphism. It does not assert the stronger
    determinant-degree congruence needed for the full Schoof trace. -/

namespace Cryptopals.SchoofFixedTorsion

open Matrix

-- Local finite instances are needed for Cauchy's theorem on fixed subgroups.
set_option linter.style.haveILetI false

variable {G : Type*} [AddCommGroup G] [Fintype G]

def fixedSubgroup (f : G →+ G) : AddSubgroup G where
  carrier := {x | f x = x}
  zero_mem' := by simp
  add_mem' := by
    intro x y hx hy
    change f x = x at hx
    change f y = y at hy
    change f (x + y) = x + y
    rw [map_add, hx, hy]
  neg_mem' := by
    intro x hx
    change f x = x at hx
    change f (-x) = -x
    simp [hx]

theorem prime_dvd_fixed_card_iff
    (f : G →+ G) (ell : ℕ) [Fact (Nat.Prime ell)] :
    ell ∣ Nat.card (fixedSubgroup f) ↔
      ∃ point : G, point ≠ 0 ∧ ell • point = 0 ∧ f point = point := by
  constructor
  · intro divides
    haveI : Fintype (fixedSubgroup f) := Fintype.ofFinite _
    obtain ⟨point, order⟩ := exists_prime_addOrderOf_dvd_card ell
      (by simpa only [Nat.card_eq_fintype_card] using divides)
    refine ⟨point.1, ?_, ?_, point.2⟩
    · intro zero
      have : point = 0 := Subtype.ext zero
      have one : (1 : ℕ) = ell := by simpa [this] using order
      exact (Fact.out : Nat.Prime ell).ne_one one.symm
    · have killed : ell • point = 0 :=
        addOrderOf_dvd_iff_nsmul_eq_zero.mp (by rw [order])
      exact congrArg Subtype.val killed
  · rintro ⟨point, nonzero, killed, fixed⟩
    let fixedPoint : fixedSubgroup f := ⟨point, fixed⟩
    have order : addOrderOf fixedPoint = ell :=
      addOrderOf_eq_prime (by ext; exact killed) (by
        intro zero
        exact nonzero (congrArg Subtype.val zero))
    haveI : Fintype (fixedSubgroup f) := Fintype.ofFinite _
    have dvd : addOrderOf fixedPoint ∣ Fintype.card (fixedSubgroup f) :=
      addOrderOf_dvd_card
    simpa only [Nat.card_eq_fintype_card, order] using dvd

/-- The rank-two linear-algebra counterpart of the fixed-point criterion. -/
theorem matrix_has_fixed_nonzero_iff_det_one_sub_zero
    (ell : ℕ) [Fact (Nat.Prime ell)]
    (M : Matrix (Fin 2) (Fin 2) (ZMod ell)) :
    (∃ v : (Fin 2 → ZMod ell), v ≠ 0 ∧ M *ᵥ v = v) ↔
      (1 - M).det = 0 := by
  rw [← Matrix.exists_mulVec_eq_zero_iff]
  simp only [Matrix.sub_mulVec, Matrix.one_mulVec, sub_eq_zero]
  constructor <;> rintro ⟨v, nonzero, equation⟩ <;>
    exact ⟨v, nonzero, equation.symm⟩

/-- On a rank-two auxiliary-prime module, singularity of `1-M` is
    equivalent to divisibility of its fixed-point subgroup's cardinality. -/
theorem prime_dvd_matrix_fixed_card_iff
    (ell : ℕ) [Fact (Nat.Prime ell)]
    (M : Matrix (Fin 2) (Fin 2) (ZMod ell)) :
    ell ∣ Nat.card (fixedSubgroup M.mulVecLin.toAddMonoidHom) ↔
      (1 - M).det = 0 := by
  rw [prime_dvd_fixed_card_iff,
    ← matrix_has_fixed_nonzero_iff_det_one_sub_zero]
  constructor
  · rintro ⟨v, nonzero, _, fixed⟩
    exact ⟨v, nonzero, fixed⟩
  · rintro ⟨v, nonzero, fixed⟩
    refine ⟨v, nonzero, ?_, fixed⟩
    ext i
    simp

/-- On the actual elliptic curve, divisibility of the rational point count
    is equivalent to a nonidentity geometric `ell`-torsion fixed point.
    This uses the already verified prime-field Frobenius descent. -/
theorem curve_order_prime_dvd_iff_fixed_torsion
    (a b : ℤ) (p ell : ℕ) [Fact p.Prime] [Fact ell.Prime]
    [(Cryptopals.QuadraticTwistCount.shortCurve
      (a : ZMod p) (b : ZMod p)).IsElliptic]
    {K : Type*} [Field K] [DecidableEq K] [CharP K p] :
    ell ∣ Nat.card (Cryptopals.QuadraticTwistCount.shortCurve
      (a : ZMod p) (b : ZMod p)).Point ↔
      ∃ point : (Cryptopals.QuadraticTwistCount.shortCurve
          (a : K) (b : K)).Point,
        point ≠ 0 ∧ ell • point = 0 ∧
          Cryptopals.SchoofFrobeniusPoint.shortCurveFrobenius
            (K := K) a b p point = point := by
  constructor
  · intro divides
    classical
    letI : NeZero p := ⟨(Fact.out : Nat.Prime p).ne_zero⟩
    letI : Fintype (ZMod p) := ZMod.fintype p
    have finiteWithZero : Finite (WithZero {xy : ZMod p × ZMod p //
        (Cryptopals.QuadraticTwistCount.shortCurve
          (a : ZMod p) (b : ZMod p)).Equation xy.1 xy.2}) := by
      change Finite (Option {xy : ZMod p × ZMod p //
        (Cryptopals.QuadraticTwistCount.shortCurve
          (a : ZMod p) (b : ZMod p)).Equation xy.1 xy.2})
      infer_instance
    letI : Finite (WithZero {xy : ZMod p × ZMod p //
        (Cryptopals.QuadraticTwistCount.shortCurve
          (a : ZMod p) (b : ZMod p)).Equation xy.1 xy.2}) := finiteWithZero
    letI : Fintype (WithZero {xy : ZMod p × ZMod p //
        (Cryptopals.QuadraticTwistCount.shortCurve
          (a : ZMod p) (b : ZMod p)).Equation xy.1 xy.2}) :=
      Fintype.ofFinite _
    let Base := (Cryptopals.QuadraticTwistCount.shortCurve
      (a : ZMod p) (b : ZMod p)).Point
    letI : Fintype Base := Fintype.ofEquiv
      (WithZero {xy : ZMod p × ZMod p //
        (Cryptopals.QuadraticTwistCount.shortCurve
          (a : ZMod p) (b : ZMod p)).Equation xy.1 xy.2})
      (Cryptopals.QuadraticTwistCount.shortCurve
        (a : ZMod p) (b : ZMod p)).pointEquiv.symm
    obtain ⟨base, order⟩ := exists_prime_addOrderOf_dvd_card ell
      (by simpa only [Nat.card_eq_fintype_card] using divides)
    let point := Cryptopals.SchoofFrobeniusPoint.shortCurvePrimeLift
      (K := K) a b p base
    refine ⟨point, ?_, ?_,
      Cryptopals.SchoofFrobeniusPoint.shortCurvePrimeLift_fixed
        (K := K) a b p base⟩
    · intro zero
      have baseZero : base = 0 :=
        (Cryptopals.SchoofFrobeniusPoint.shortCurvePrimeLift_injective
          (K := K) a b p) (by
            simpa only [point,
              Cryptopals.SchoofFrobeniusPoint.shortCurvePrimeLift_zero]
              using zero)
      have one : (1 : ℕ) = ell := by simpa [baseZero] using order
      exact (Fact.out : Nat.Prime ell).ne_one one.symm
    · have killed : ell • base = 0 :=
        addOrderOf_dvd_iff_nsmul_eq_zero.mp (by rw [order])
      simpa only [point,
        Cryptopals.SchoofFrobeniusPoint.shortCurvePrimeLift_nsmul,
        Cryptopals.SchoofFrobeniusPoint.shortCurvePrimeLift_zero]
        using congrArg
          (Cryptopals.SchoofFrobeniusPoint.shortCurvePrimeLift
            (K := K) a b p) killed
  · rintro ⟨point, nonzero, killed, fixed⟩
    exact Cryptopals.SchoofFrobeniusPoint.auxiliary_prime_dvd_card_of_fixed_torsion
      (K := K) a b p ell point nonzero killed fixed

local instance torsionZModModule (ell : ℕ)
    {H : Type*} [AddCommGroup H] :
    Module (ZMod ell) (AddSubgroup.torsionBy H ell) :=
  AddSubgroup.torsionBy.zmodModule

/-- For a genuine rank-two representation of geometric `ell`-torsion,
    the zero residue of `det(1-π)` agrees with divisibility of the actual
    rational curve order. This is the zero/nonzero portion of Schoof's
    determinant-count law, requiring no isogeny-degree assumption. -/
theorem curve_order_prime_dvd_iff_matrix_fixed_det_zero
    (a b : ℤ) (p ell : ℕ) [Fact p.Prime] [Fact ell.Prime]
    [(Cryptopals.QuadraticTwistCount.shortCurve
      (a : ZMod p) (b : ZMod p)).IsElliptic]
    {K : Type*} [Field K] [DecidableEq K] [CharP K p]
    [(Cryptopals.QuadraticTwistCount.shortCurve
      (a : K) (b : K)).IsElliptic]
    (coordinates :
      AddSubgroup.torsionBy
        (Cryptopals.QuadraticTwistCount.shortCurve
          (a : K) (b : K)).Point ell ≃ₗ[ZMod ell]
        (Fin 2 → ZMod ell))
    (M : Matrix (Fin 2) (Fin 2) (ZMod ell))
    (represents : ∀ point,
      coordinates
        (Cryptopals.SchoofFrobeniusMatrix.curveTorsionFrobenius
          (K := K) p a b ell point) = M *ᵥ coordinates point) :
    ell ∣ Nat.card (Cryptopals.QuadraticTwistCount.shortCurve
      (a : ZMod p) (b : ZMod p)).Point ↔
      (1 - M).det = 0 := by
  rw [curve_order_prime_dvd_iff_fixed_torsion (K := K) a b p ell,
    ← matrix_has_fixed_nonzero_iff_det_one_sub_zero]
  constructor
  · rintro ⟨point, nonzero, killed, fixed⟩
    let torsion : AddSubgroup.torsionBy
        (Cryptopals.QuadraticTwistCount.shortCurve
          (a : K) (b : K)).Point ell :=
      ⟨point, AddSubgroup.torsionBy.nsmul_iff.mpr killed⟩
    refine ⟨coordinates torsion, ?_, ?_⟩
    · intro zero
      have torsionZero : torsion = 0 := coordinates.injective
        (by simpa using zero)
      exact nonzero (congrArg Subtype.val torsionZero)
    · rw [← represents torsion]
      congr 1
      apply Subtype.ext
      exact fixed
  · rintro ⟨v, nonzero, fixed⟩
    let torsion := coordinates.symm v
    have torsionFixed :
        Cryptopals.SchoofFrobeniusMatrix.curveTorsionFrobenius
          (K := K) p a b ell torsion = torsion :=
      coordinates.injective (by
        rw [represents, LinearEquiv.apply_symm_apply, fixed])
    refine ⟨torsion.1, ?_, ?_, ?_⟩
    · intro zero
      apply nonzero
      have torsionZero : torsion = 0 := Subtype.ext zero
      calc
        v = coordinates torsion := (coordinates.apply_symm_apply v).symm
        _ = coordinates 0 := congrArg coordinates torsionZero
        _ = 0 := map_zero coordinates
    · exact AddSubgroup.torsionBy.nsmul_iff.mp torsion.property
    · exact congrArg Subtype.val torsionFixed

/-- Once the classical division-polynomial argument supplies `ell²`
    geometric torsion points, the canonical matrix constructed from that
    cardinality has the correct zero determinant/count residue. -/
theorem curve_order_prime_dvd_iff_canonical_matrix_fixed_det_zero
    (a b : ℤ) (p ell : ℕ) [Fact p.Prime] [Fact ell.Prime]
    [(Cryptopals.QuadraticTwistCount.shortCurve
      (a : ZMod p) (b : ZMod p)).IsElliptic]
    {K : Type*} [Field K] [DecidableEq K] [CharP K p]
    [(Cryptopals.QuadraticTwistCount.shortCurve
      (a : K) (b : K)).IsElliptic]
    [Fintype (AddSubgroup.torsionBy
      (Cryptopals.QuadraticTwistCount.shortCurve
        (a : K) (b : K)).Point ell)]
    (card : Fintype.card (AddSubgroup.torsionBy
      (Cryptopals.QuadraticTwistCount.shortCurve
        (a : K) (b : K)).Point ell) = ell ^ 2) :
    ell ∣ Nat.card (Cryptopals.QuadraticTwistCount.shortCurve
      (a : ZMod p) (b : ZMod p)).Point ↔
      (1 - Cryptopals.SchoofFrobeniusMatrix.matrixOfEndomorphism
        ell card (Cryptopals.SchoofFrobeniusMatrix.curveTorsionFrobenius
          (K := K) p a b ell)).det = 0 := by
  exact curve_order_prime_dvd_iff_matrix_fixed_det_zero
    (K := K) a b p ell
    (Cryptopals.SchoofFrobeniusMatrix.coordinatesOfCard ell card)
    (Cryptopals.SchoofFrobeniusMatrix.matrixOfEndomorphism ell card
      (Cryptopals.SchoofFrobeniusMatrix.curveTorsionFrobenius
        (K := K) p a b ell))
    (Cryptopals.SchoofFrobeniusMatrix.matrixOfEndomorphism_represents
      ell card (Cryptopals.SchoofFrobeniusMatrix.curveTorsionFrobenius
        (K := K) p a b ell))

/-- For an auxiliary prime dividing the actual curve order, the geometric
    zero-residue theorem and a Frobenius determinant certificate give the
    exact trace equation tested by the Schoof torsion scan. -/
theorem divisible_curve_order_canonical_trace_scan
    (a b : ℤ) (p ell : ℕ) [Fact p.Prime] [Fact ell.Prime]
    [(Cryptopals.QuadraticTwistCount.shortCurve
      (a : ZMod p) (b : ZMod p)).IsElliptic]
    {K : Type*} [Field K] [DecidableEq K] [CharP K p]
    [(Cryptopals.QuadraticTwistCount.shortCurve
      (a : K) (b : K)).IsElliptic]
    [Fintype (AddSubgroup.torsionBy
      (Cryptopals.QuadraticTwistCount.shortCurve
        (a : K) (b : K)).Point ell)]
    (card : Fintype.card (AddSubgroup.torsionBy
      (Cryptopals.QuadraticTwistCount.shortCurve
        (a : K) (b : K)).Point ell) = ell ^ 2)
    (determinant :
      (Cryptopals.SchoofFrobeniusMatrix.matrixOfEndomorphism
        ell card (Cryptopals.SchoofFrobeniusMatrix.curveTorsionFrobenius
          (K := K) p a b ell)).det = (p : ZMod ell))
    (divides : ell ∣ Nat.card
      (Cryptopals.QuadraticTwistCount.shortCurve
        (a : ZMod p) (b : ZMod p)).Point) :
    ∃ t : ℕ, t < ell ∧
      (t : ZMod ell) =
        (((p : ℤ) + 1 - Nat.card
          (Cryptopals.QuadraticTwistCount.shortCurve
            (a : ZMod p) (b : ZMod p)).Point : ℤ) : ZMod ell) ∧
      ∀ point : AddSubgroup.torsionBy
          (Cryptopals.QuadraticTwistCount.shortCurve
            (a : K) (b : K)).Point ell,
        Cryptopals.SchoofFrobeniusMatrix.curveTorsionFrobenius
          (K := K) p a b ell
          (Cryptopals.SchoofFrobeniusMatrix.curveTorsionFrobenius
            (K := K) p a b ell point) + p • point =
          t • Cryptopals.SchoofFrobeniusMatrix.curveTorsionFrobenius
            (K := K) p a b ell point := by
  have fixedZero :=
    (curve_order_prime_dvd_iff_canonical_matrix_fixed_det_zero
      (K := K) a b p ell card).mp divides
  obtain ⟨t, bound, tResidue, scan⟩ :=
    Cryptopals.SchoofFrobeniusMatrix.trace_scan_of_card_det_and_fixed_count
      ell p 0 card
      (Cryptopals.SchoofFrobeniusMatrix.curveTorsionFrobenius
        (K := K) p a b ell) determinant (by simpa using fixedZero)
  refine ⟨t, bound, ?_, scan⟩
  have countZero :
      (Nat.card (Cryptopals.QuadraticTwistCount.shortCurve
        (a : ZMod p) (b : ZMod p)).Point : ZMod ell) = 0 :=
    (ZMod.natCast_eq_zero_iff _ _).mpr divides
  simpa [countZero] using tResidue

/-- Any bounded residue accepted by the actual torsion scan is the curve's
    true trace residue in the divisible-order branch. -/
theorem divisible_curve_order_unique_scan_residue
    (a b : ℤ) (p ell candidate : ℕ)
    [Fact p.Prime] [Fact ell.Prime]
    [(Cryptopals.QuadraticTwistCount.shortCurve
      (a : ZMod p) (b : ZMod p)).IsElliptic]
    {K : Type*} [Field K] [DecidableEq K] [CharP K p]
    [(Cryptopals.QuadraticTwistCount.shortCurve
      (a : K) (b : K)).IsElliptic]
    [Fintype (AddSubgroup.torsionBy
      (Cryptopals.QuadraticTwistCount.shortCurve
        (a : K) (b : K)).Point ell)]
    (card : Fintype.card (AddSubgroup.torsionBy
      (Cryptopals.QuadraticTwistCount.shortCurve
        (a : K) (b : K)).Point ell) = ell ^ 2)
    (determinant :
      (Cryptopals.SchoofFrobeniusMatrix.matrixOfEndomorphism
        ell card (Cryptopals.SchoofFrobeniusMatrix.curveTorsionFrobenius
          (K := K) p a b ell)).det = (p : ZMod ell))
    (primeToAux : (p : ZMod ell) ≠ 0)
    (divides : ell ∣ Nat.card
      (Cryptopals.QuadraticTwistCount.shortCurve
        (a : ZMod p) (b : ZMod p)).Point)
    (point : AddSubgroup.torsionBy
      (Cryptopals.QuadraticTwistCount.shortCurve
        (a : K) (b : K)).Point ell)
    (pointNonzero : point ≠ 0)
    (candidateBound : candidate < ell)
    (candidateEquation :
      Cryptopals.SchoofFrobeniusMatrix.curveTorsionFrobenius
        (K := K) p a b ell
        (Cryptopals.SchoofFrobeniusMatrix.curveTorsionFrobenius
          (K := K) p a b ell point) + p • point =
        candidate • Cryptopals.SchoofFrobeniusMatrix.curveTorsionFrobenius
          (K := K) p a b ell point) :
    (candidate : ZMod ell) =
      (((p : ℤ) + 1 - Nat.card
        (Cryptopals.QuadraticTwistCount.shortCurve
          (a : ZMod p) (b : ZMod p)).Point : ℤ) : ZMod ell) := by
  have fixedZero :=
    (curve_order_prime_dvd_iff_canonical_matrix_fixed_det_zero
      (K := K) a b p ell card).mp divides
  have recovered :=
    Cryptopals.SchoofFrobeniusMatrix.unique_trace_residue_of_card_det_and_fixed_count
      ell p 0 candidate card
      (Cryptopals.SchoofFrobeniusMatrix.curveTorsionFrobenius
        (K := K) p a b ell)
      determinant primeToAux (by simpa using fixedZero)
      point pointNonzero candidateBound candidateEquation
  have countZero :
      (Nat.card (Cryptopals.QuadraticTwistCount.shortCurve
        (a : ZMod p) (b : ZMod p)).Point : ZMod ell) = 0 :=
    (ZMod.natCast_eq_zero_iff _ _).mpr divides
  simpa [countZero] using recovered

end Cryptopals.SchoofFixedTorsion
