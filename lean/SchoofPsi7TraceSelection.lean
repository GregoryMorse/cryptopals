import SchoofPsi7Frobenius
import SchoofTraceCRT
import SchoofProjectiveScale

/-! The complete bounded trace scan for the published curve's genuine
    seven-torsion. This identifies the unique residue accepted by the
    group-law predicate; source-array refinement is a separate boundary. -/
namespace Cryptopals.SchoofPsi7TraceSelection

private abbrev field : ℕ := 233970423115425145524320034830162017933

private instance : Fact (Nat.Prime field) :=
  ⟨by simpa [field] using
    Cryptopals.PrattField.published_field_prime_literal⟩

private instance : Fact (Nat.Prime 7) := ⟨by decide⟩

local instance torsionZModModule
    {G : Type*} [AddCommGroup G] :
    Module (ZMod 7) (AddSubgroup.torsionBy G 7) :=
  AddSubgroup.torsionBy.zmodModule

/-- Every nonidentity seven-torsion point yields exactly the residue four
    in the exhaustive group trace scan. -/
theorem published_geometric_trace_scan_singleton
    {K : Type*} [Field K] [IsAlgClosed K] [DecidableEq K]
    [Algebra (ZMod field) K] [CharP K field]
    [(Cryptopals.QuadraticTwistCount.shortCurve
      ((-95051 : ℤ) : K) ((11279326 : ℤ) : K)).IsElliptic]
    (point : AddSubgroup.torsionBy
      (Cryptopals.QuadraticTwistCount.shortCurve
        ((-95051 : ℤ) : K) ((11279326 : ℤ) : K)).Point 7)
    (nonzero : point ≠ 0) :
    let frobenius :=
      Cryptopals.SchoofFrobeniusMatrix.curveTorsionFrobenius
        (K := K) field (-95051) 11279326 7
    Cryptopals.SchoofTraceCRT.matchingTraces 7
      (fun candidate => decide
        (frobenius (frobenius point) + field • point =
          candidate • frobenius point)) = [4] := by
  classical
  let frobenius :=
    Cryptopals.SchoofFrobeniusMatrix.curveTorsionFrobenius
      (K := K) field (-95051) 11279326 7
  obtain ⟨coordinates, matrix, represents, trace, determinant⟩ :=
    Cryptopals.SchoofPsi7Frobenius.published_seven_torsion_invariants
      (K := K)
  have matrixNonzero : matrix.det ≠ 0 := by
    rw [determinant]
    decide
  have invertible : IsUnit matrix :=
    matrix.isUnit_iff_isUnit_det.mpr
      (isUnit_iff_ne_zero.mpr matrixNonzero)
  have injectiveVector : Function.Injective matrix.mulVec :=
    Matrix.mulVec_injective_iff.mpr
      (Matrix.linearIndependent_cols_of_isUnit invertible)
  have injective : Function.Injective frobenius := by
    intro x y equal
    apply coordinates.injective
    apply injectiveVector
    rw [← represents x, ← represents y]
    exact congrArg coordinates equal
  have pointOrder : addOrderOf point = 7 := by
    apply Cryptopals.SchoofTraceCRT.prime_torsion_exact_order
      7 (Fact.out : Nat.Prime 7) point nonzero
    apply Subtype.ext
    simpa only [AddSubgroup.coe_nsmul, AddSubgroup.coe_zero] using
      AddSubgroup.torsionBy.nsmul_iff.mp point.property
  have imageOrder : addOrderOf (frobenius point) = 7 := by
    have preserved :=
      Cryptopals.SchoofTraceCRT.add_order_preserved_by_injective_map
        frobenius.toAddMonoidHom injective point
    exact preserved.trans pointOrder
  have equation : frobenius (frobenius point) + field • point =
      4 • frobenius point := by
    exact Cryptopals.SchoofFrobeniusMatrix.trace_scan_of_rank_two_representation
      7 field 4 coordinates frobenius matrix represents determinant trace point
  exact Cryptopals.SchoofTraceCRT.matching_group_traces_singleton
    7 field 4 point (frobenius point) (frobenius (frobenius point))
    imageOrder (by decide) equation

/-- The source-shaped incremental candidate loop has the same unique
    outcome, without recomputing scalar multiples for each candidate. -/
theorem published_incremental_trace_scan_singleton
    {K : Type*} [Field K] [IsAlgClosed K] [DecidableEq K]
    [Algebra (ZMod field) K] [CharP K field]
    [(Cryptopals.QuadraticTwistCount.shortCurve
      ((-95051 : ℤ) : K) ((11279326 : ℤ) : K)).IsElliptic]
    (point : AddSubgroup.torsionBy
      (Cryptopals.QuadraticTwistCount.shortCurve
        ((-95051 : ℤ) : K) ((11279326 : ℤ) : K)).Point 7)
    (nonzero : point ≠ 0) :
    let frobenius :=
      Cryptopals.SchoofFrobeniusMatrix.curveTorsionFrobenius
        (K := K) field (-95051) 11279326 7
    Cryptopals.SchoofTraceCRT.incrementalMatchesFrom
      (frobenius (frobenius point) + field • point)
      (frobenius point) 7 0 0 = [4] := by
  classical
  let frobenius :=
    Cryptopals.SchoofFrobeniusMatrix.curveTorsionFrobenius
      (K := K) field (-95051) 11279326 7
  dsimp only
  rw [Cryptopals.SchoofTraceCRT.incrementalMatches_eq_matchingTraces]
  exact published_geometric_trace_scan_singleton point nonzero

/-- The verified Jacobian add/scale and equality operations accept exactly
    residue four at any finite geometric seven-torsion point. -/
theorem published_projective_trace_scan_singleton
    {K : Type*} [Field K] [DecidableEq K]
    [Algebra (ZMod field) K] [CharP K field]
    [(Cryptopals.QuadraticTwistCount.shortCurve
      ((-95051 : ℤ) : K) ((11279326 : ℤ) : K)).IsElliptic]
    (x y : K)
    (onCurve : (Cryptopals.QuadraticTwistCount.shortCurve
      ((-95051 : ℤ) : K) ((11279326 : ℤ) : K)).Nonsingular x y)
    (killed : 7 • WeierstrassCurve.Affine.Point.some x y onCurve = 0) :
    Cryptopals.SchoofTraceCRT.matchingTraces 7
      (fun candidate => decide (Cryptopals.SchoofProjective.samePoint
        (Cryptopals.SchoofProjectiveScale.add
          Cryptopals.SchoofPsi5Published.published_two_nonzero
          (Cryptopals.SchoofProjectiveScale.frobeniusTwiceCertified
            (-95051) 11279326 field x y onCurve)
          (Cryptopals.SchoofProjectiveScale.scale
            Cryptopals.SchoofPsi5Published.published_two_nonzero
            (field % 7)
            (Cryptopals.SchoofProjectiveScale.affineCertified
              ((-95051 : ℤ) : K) ((11279326 : ℤ) : K) x y onCurve))).raw
        (Cryptopals.SchoofProjectiveScale.scale
          Cryptopals.SchoofPsi5Published.published_two_nonzero
          candidate
          (Cryptopals.SchoofProjectiveScale.frobeniusCertified
            (-95051) 11279326 field x y onCurve)).raw)) = [4] := by
  let a : K := ((-95051 : ℤ) : K)
  let b : K := ((11279326 : ℤ) : K)
  let point := Cryptopals.SchoofProjectiveScale.affineCertified a b x y onCurve
  let first := Cryptopals.SchoofProjectiveScale.frobeniusCertified
    (-95051) 11279326 field x y onCurve
  let second := Cryptopals.SchoofProjectiveScale.frobeniusTwiceCertified
    (-95051) 11279326 field x y onCurve
  let frobenius := Cryptopals.SchoofFrobeniusPoint.shortCurveFrobenius
    (K := K) (-95051) 11279326 field
  have pointOrder : addOrderOf (Cryptopals.SchoofProjectiveScale.decoded point) = 7 := by
    apply Cryptopals.SchoofTraceCRT.prime_torsion_exact_order
      7 (Fact.out : Nat.Prime 7) _
    · simp [point, Cryptopals.SchoofProjectiveScale.decoded_affineCertified]
    · simpa [point, Cryptopals.SchoofProjectiveScale.decoded_affineCertified] using killed
  have imageOrder : addOrderOf (Cryptopals.SchoofProjectiveScale.decoded first) = 7 := by
    rw [Cryptopals.SchoofProjectiveScale.decoded_frobeniusCertified,
      Cryptopals.SchoofTraceCRT.add_order_preserved_by_injective_map
        frobenius
        (Cryptopals.SchoofFrobeniusPoint.shortCurveFrobenius_injective
          (K := K) (-95051) 11279326 field)]
    exact pointOrder
  have scan := Cryptopals.SchoofPsi7GeometricScan.group_scan_on_seven_torsion
    (WeierstrassCurve.Affine.Point.some x y onCurve) killed
  have scalar : field • (Cryptopals.SchoofProjectiveScale.decoded point) =
      Cryptopals.SchoofProjectiveScale.decoded point := by
    have reduced := mod_addOrderOf_nsmul
      (Cryptopals.SchoofProjectiveScale.decoded point) field
    have modSeven : field % 7 = 1 := by decide
    simpa [pointOrder, modSeven] using reduced.symm
  have equation : Cryptopals.SchoofProjectiveScale.decoded second +
      field • Cryptopals.SchoofProjectiveScale.decoded point =
      4 • Cryptopals.SchoofProjectiveScale.decoded first := by
    rw [Cryptopals.SchoofProjectiveScale.decoded_frobeniusTwiceCertified,
      Cryptopals.SchoofProjectiveScale.decoded_frobeniusCertified,
      Cryptopals.SchoofProjectiveScale.decoded_affineCertified]
    have scalarPoint : field • WeierstrassCurve.Affine.Point.some x y onCurve =
        WeierstrassCurve.Affine.Point.some x y onCurve := by
      simpa only [point, Cryptopals.SchoofProjectiveScale.decoded_affineCertified]
        using scalar
    rw [scalarPoint]
    exact scan
  exact Cryptopals.SchoofProjectiveScale.certified_trace_scan_singleton
    Cryptopals.SchoofPsi5Published.published_two_nonzero
    7 field 4 point first second pointOrder imageOrder
    (by decide) equation

end Cryptopals.SchoofPsi7TraceSelection
