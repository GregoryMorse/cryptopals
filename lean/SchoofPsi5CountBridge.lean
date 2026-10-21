import SchoofPsi5FrobeniusTrace
import PublishedCurveOrdersCertified
import SchoofFrobeniusMatrix

/-! An unconditional five-torsion instance of the fixed-point determinant
    congruence on the published 128-bit curve. The point count comes from
    the independent Mathlib point-order certificate, while the matrix
    invariants come from the division-polynomial Frobenius calculation. -/

namespace Cryptopals.SchoofPsi5CountBridge

open Matrix
open Cryptopals.QuadraticTwistCount

private abbrev field : ℕ := 233970423115425145524320034830162017933

private instance : Fact (Nat.Prime field) :=
  ⟨by simpa [field] using
    Cryptopals.PrattField.published_field_prime_literal⟩

private instance : Fact (Nat.Prime 5) := ⟨by decide⟩

local instance torsionZModModule
    {G : Type*} [AddCommGroup G] :
    Module (ZMod 5) (AddSubgroup.torsionBy G 5) :=
  AddSubgroup.torsionBy.zmodModule

theorem published_base_order :
    Nat.card (Cryptopals.ConcreteCurve.curve
      (11279326 : Cryptopals.ConcreteCurve.F)).Point =
        233970423115425145498902418297807005944 := by
  exact Cryptopals.PublishedCurveOrdersCertified.all_published_orders.1

/-- At the published auxiliary prime five, the independently certified
    curve order equals the determinant of `1 - Frobenius` modulo five.
    This proves this concrete instance without a general isogeny-degree
    theorem; the general law remains a separate obligation. -/
theorem published_five_fixed_determinant
    {K : Type*} [Field K] [IsAlgClosed K] [DecidableEq K]
    [Algebra (ZMod field) K] [CharP K field]
    [(shortCurve ((-95051 : ℤ) : K) ((11279326 : ℤ) : K)).IsElliptic] :
    ∃ coordinates :
        (AddSubgroup.torsionBy
          (shortCurve ((-95051 : ℤ) : K)
            ((11279326 : ℤ) : K)).Point 5) ≃ₗ[ZMod 5]
          (Fin 2 → ZMod 5),
      ∃ matrix : Matrix (Fin 2) (Fin 2) (ZMod 5),
        (∀ point,
          coordinates
            (Cryptopals.SchoofFrobeniusMatrix.curveTorsionFrobenius
              field (-95051) 11279326 5 point) =
            matrix *ᵥ coordinates point) ∧
        matrix.trace =
          (((field : ℤ) + 1 -
            Nat.card (Cryptopals.ConcreteCurve.curve
              (11279326 : Cryptopals.ConcreteCurve.F)).Point : ℤ) : ZMod 5) ∧
        (1 - matrix).det =
          (Nat.card (Cryptopals.ConcreteCurve.curve
            (11279326 : Cryptopals.ConcreteCurve.F)).Point : ZMod 5) := by
  obtain ⟨coordinates, matrix, represents, traceZero, determinant⟩ :=
    Cryptopals.SchoofPsi5FrobeniusTrace.published_five_torsion_trace_det
      (K := K)
  refine ⟨coordinates, matrix, represents, ?_, ?_⟩
  · rw [published_base_order, traceZero]
    decide
  · rw [Cryptopals.SchoofFrobeniusMatrix.det_one_sub_rank_two,
      traceZero, determinant, published_base_order]
    decide

/-- The exact residue scan equation at `ell = 5` holds on every genuine
    five-torsion point, and its residue is the published curve's actual
    `p + 1 - #E(F_p)` trace modulo five. -/
theorem published_five_trace_scan_matches_order
    {K : Type*} [Field K] [IsAlgClosed K] [DecidableEq K]
    [Algebra (ZMod field) K] [CharP K field]
    [(shortCurve ((-95051 : ℤ) : K) ((11279326 : ℤ) : K)).IsElliptic] :
    ∃ t : ℕ, t < 5 ∧
      (t : ZMod 5) =
        (((field : ℤ) + 1 -
          Nat.card (Cryptopals.ConcreteCurve.curve
            (11279326 : Cryptopals.ConcreteCurve.F)).Point : ℤ) : ZMod 5) ∧
      ∀ point : AddSubgroup.torsionBy
          (shortCurve ((-95051 : ℤ) : K)
            ((11279326 : ℤ) : K)).Point 5,
        let frobenius :=
          Cryptopals.SchoofFrobeniusMatrix.curveTorsionFrobenius
            field (-95051) 11279326 5
        frobenius (frobenius point) + field • point =
          t • frobenius point := by
  obtain ⟨coordinates, matrix, represents, traceZero, determinant⟩ :=
    Cryptopals.SchoofPsi5FrobeniusTrace.published_five_torsion_trace_det
      (K := K)
  have fixedCount : (1 - matrix).det =
      (Nat.card (Cryptopals.ConcreteCurve.curve
        (11279326 : Cryptopals.ConcreteCurve.F)).Point : ZMod 5) := by
    rw [Cryptopals.SchoofFrobeniusMatrix.det_one_sub_rank_two,
      traceZero, determinant, published_base_order]
    decide
  exact Cryptopals.SchoofFrobeniusMatrix.trace_scan_of_det_and_fixed_count
    5 field
    (Nat.card (Cryptopals.ConcreteCurve.curve
      (11279326 : Cryptopals.ConcreteCurve.F)).Point)
    coordinates
    (Cryptopals.SchoofFrobeniusMatrix.curveTorsionFrobenius
      (K := K) field (-95051) 11279326 5)
    matrix represents determinant fixedCount

theorem published_five_trace_residue_zero
    {K : Type*} [Field K] [IsAlgClosed K] [DecidableEq K]
    [Algebra (ZMod field) K] [CharP K field]
    [(shortCurve ((-95051 : ℤ) : K) ((11279326 : ℤ) : K)).IsElliptic]
    (point : AddSubgroup.torsionBy
      (shortCurve ((-95051 : ℤ) : K)
        ((11279326 : ℤ) : K)).Point 5) :
    let frobenius :=
      Cryptopals.SchoofFrobeniusMatrix.curveTorsionFrobenius
        field (-95051) 11279326 5
    frobenius (frobenius point) + field • point = 0 := by
  obtain ⟨coordinates, matrix, represents, traceZero, determinant⟩ :=
    Cryptopals.SchoofPsi5FrobeniusTrace.published_five_torsion_trace_det
      (K := K)
  have equation :=
    Cryptopals.SchoofFrobeniusMatrix.trace_scan_of_rank_two_representation
      5 field 0 coordinates
      (Cryptopals.SchoofFrobeniusMatrix.curveTorsionFrobenius
        (K := K) field (-95051) 11279326 5)
      matrix represents determinant (by simpa using traceZero) point
  simpa using equation

end Cryptopals.SchoofPsi5CountBridge
