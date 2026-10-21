import SchoofPsi7Frobenius
import PublishedCurveOrdersCertified

/-! Connect the concrete seven-torsion scan certificate to the independently
    certified published curve order. The conditional implication is retained
    as a modular lemma; the checked geometric scan discharges its premise
    in the final theorem. -/
namespace Cryptopals.SchoofPsi7CountBridge

open Matrix

private abbrev field : ℕ := 233970423115425145524320034830162017933

private instance : Fact (Nat.Prime field) :=
  ⟨by simpa [field] using
    Cryptopals.PrattField.published_field_prime_literal⟩

private instance : Fact (Nat.Prime 7) := ⟨by decide⟩

local instance torsionZModModule
    {G : Type*} [AddCommGroup G] :
    Module (ZMod 7) (AddSubgroup.torsionBy G 7) :=
  AddSubgroup.torsionBy.zmodModule

theorem published_base_order :
    Nat.card (Cryptopals.ConcreteCurve.curve
      (11279326 : Cryptopals.ConcreteCurve.F)).Point =
        233970423115425145498902418297807005944 := by
  exact Cryptopals.PublishedCurveOrdersCertified.all_published_orders.1

/-- Once the quotient-ring scan equation is proved for all seven-torsion
    points, the actual Frobenius matrix has the trace predicted by the
    independent point-order certificate, and its `1 - π` determinant is
    that point count modulo seven. -/
theorem published_seven_fixed_determinant_of_scan_four
    {K : Type*} [Field K] [IsAlgClosed K] [DecidableEq K]
    [Algebra (ZMod field) K] [CharP K field]
    [(Cryptopals.QuadraticTwistCount.shortCurve
      ((-95051 : ℤ) : K) ((11279326 : ℤ) : K)).IsElliptic]
    (scan : ∀ point : AddSubgroup.torsionBy
      (Cryptopals.QuadraticTwistCount.shortCurve
        ((-95051 : ℤ) : K) ((11279326 : ℤ) : K)).Point 7,
      let frobenius :=
        Cryptopals.SchoofFrobeniusMatrix.curveTorsionFrobenius
          (K := K) field (-95051) 11279326 7
      frobenius (frobenius point) + point = 4 • frobenius point) :
    ∃ coordinates :
        (AddSubgroup.torsionBy
          (Cryptopals.QuadraticTwistCount.shortCurve
            ((-95051 : ℤ) : K) ((11279326 : ℤ) : K)).Point 7) ≃ₗ[ZMod 7]
          (Fin 2 → ZMod 7),
      ∃ matrix : Matrix (Fin 2) (Fin 2) (ZMod 7),
        (∀ point,
          coordinates
            (Cryptopals.SchoofFrobeniusMatrix.curveTorsionFrobenius
              field (-95051) 11279326 7 point) =
            matrix *ᵥ coordinates point) ∧
        matrix.trace =
          (((field : ℤ) + 1 -
            Nat.card (Cryptopals.ConcreteCurve.curve
              (11279326 : Cryptopals.ConcreteCurve.F)).Point : ℤ) : ZMod 7) ∧
        (1 - matrix).det =
          (Nat.card (Cryptopals.ConcreteCurve.curve
            (11279326 : Cryptopals.ConcreteCurve.F)).Point : ZMod 7) := by
  obtain ⟨coordinates, matrix, represents, traceFour, determinant⟩ :=
    Cryptopals.SchoofPsi7Frobenius.published_seven_torsion_invariants_of_scan_four
      (K := K) scan
  refine ⟨coordinates, matrix, represents, ?_, ?_⟩
  · rw [published_base_order, traceFour]
    decide
  · rw [Cryptopals.SchoofFrobeniusMatrix.det_one_sub_rank_two,
      traceFour, determinant, published_base_order]
    decide

/-- Unconditional seven-torsion point-count congruence for the published
    curve, using the fully checked geometric scan. -/
theorem published_seven_fixed_determinant
    {K : Type*} [Field K] [IsAlgClosed K] [DecidableEq K]
    [Algebra (ZMod field) K] [CharP K field]
    [(Cryptopals.QuadraticTwistCount.shortCurve
      ((-95051 : ℤ) : K) ((11279326 : ℤ) : K)).IsElliptic] :
    ∃ coordinates :
        (AddSubgroup.torsionBy
          (Cryptopals.QuadraticTwistCount.shortCurve
            ((-95051 : ℤ) : K) ((11279326 : ℤ) : K)).Point 7) ≃ₗ[ZMod 7]
          (Fin 2 → ZMod 7),
      ∃ matrix : Matrix (Fin 2) (Fin 2) (ZMod 7),
        (∀ point,
          coordinates
            (Cryptopals.SchoofFrobeniusMatrix.curveTorsionFrobenius
              field (-95051) 11279326 7 point) =
            matrix *ᵥ coordinates point) ∧
        matrix.trace =
          (((field : ℤ) + 1 -
            Nat.card (Cryptopals.ConcreteCurve.curve
              (11279326 : Cryptopals.ConcreteCurve.F)).Point : ℤ) : ZMod 7) ∧
        (1 - matrix).det =
          (Nat.card (Cryptopals.ConcreteCurve.curve
            (11279326 : Cryptopals.ConcreteCurve.F)).Point : ZMod 7) := by
  exact published_seven_fixed_determinant_of_scan_four (K := K)
    Cryptopals.SchoofPsi7GeometricScan.published_seven_torsion_scan

end Cryptopals.SchoofPsi7CountBridge
