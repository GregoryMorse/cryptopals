import SchoofPsi19FrobeniusTrace
import SchoofTraceCRT
import SchoofProjectiveScale
import SchoofPsi5Published

/-! The computed matrix residue determines the unique group-law candidate
    in the full bounded nineteen-torsion Schoof scan. -/
namespace Cryptopals.SchoofPsi19TraceSelection

private abbrev field : ℕ := 233970423115425145524320034830162017933

private instance : Fact (Nat.Prime field) :=
  ⟨by simpa [field] using
    Cryptopals.PrattField.published_field_prime_literal⟩

private instance : Fact (Nat.Prime 19) := ⟨by decide⟩

local instance torsionZModModule
    {G : Type*} [AddCommGroup G] :
    Module (ZMod 19) (AddSubgroup.torsionBy G 19) :=
  AddSubgroup.torsionBy.zmodModule

/-- A nonzero geometric torsion point accepts exactly trace residue 8. -/
theorem published_geometric_trace_scan_singleton
    {K : Type*} [Field K] [IsAlgClosed K] [DecidableEq K]
    [Algebra (ZMod field) K] [CharP K field]
    [(Cryptopals.QuadraticTwistCount.shortCurve
      ((-95051 : ℤ) : K) ((11279326 : ℤ) : K)).IsElliptic]
    (point : AddSubgroup.torsionBy
      (Cryptopals.QuadraticTwistCount.shortCurve
        ((-95051 : ℤ) : K) ((11279326 : ℤ) : K)).Point 19)
    (nonzero : point ≠ 0) :
    let frobenius :=
      Cryptopals.SchoofFrobeniusMatrix.curveTorsionFrobenius
        (K := K) field (-95051) 11279326 19
    Cryptopals.SchoofTraceCRT.matchingTraces 19
      (fun candidate => decide
        (frobenius (frobenius point) + field • point =
          candidate • frobenius point)) = [8] := by
  classical
  let frobenius :=
    Cryptopals.SchoofFrobeniusMatrix.curveTorsionFrobenius
      (K := K) field (-95051) 11279326 19
  obtain ⟨coordinates, matrix, represents, trace, determinant⟩ :=
    Cryptopals.SchoofPsi19FrobeniusTrace.published_nineteen_torsion_matrix_trace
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
  have pointOrder : addOrderOf point = 19 := by
    apply Cryptopals.SchoofTraceCRT.prime_torsion_exact_order
      19 (Fact.out : Nat.Prime 19) point nonzero
    apply Subtype.ext
    simpa only [AddSubgroup.coe_nsmul, AddSubgroup.coe_zero] using
      AddSubgroup.torsionBy.nsmul_iff.mp point.property
  have imageOrder : addOrderOf (frobenius point) = 19 := by
    have preserved :=
      Cryptopals.SchoofTraceCRT.add_order_preserved_by_injective_map
        frobenius.toAddMonoidHom injective point
    exact preserved.trans pointOrder
  have equation : frobenius (frobenius point) + field • point =
      8 • frobenius point := by
    exact Cryptopals.SchoofFrobeniusMatrix.trace_scan_of_rank_two_representation
      19 field 8 coordinates frobenius matrix represents determinant trace point
  exact Cryptopals.SchoofTraceCRT.matching_group_traces_singleton
    19 field 8 point (frobenius point) (frobenius (frobenius point))
    imageOrder (by decide) equation

/-- The host's incremental candidate loop has the same unique result
    when interpreted in the geometric torsion group. -/
theorem published_incremental_trace_scan_singleton
    {K : Type*} [Field K] [IsAlgClosed K] [DecidableEq K]
    [Algebra (ZMod field) K] [CharP K field]
    [(Cryptopals.QuadraticTwistCount.shortCurve
      ((-95051 : ℤ) : K) ((11279326 : ℤ) : K)).IsElliptic]
    (point : AddSubgroup.torsionBy
      (Cryptopals.QuadraticTwistCount.shortCurve
        ((-95051 : ℤ) : K) ((11279326 : ℤ) : K)).Point 19)
    (nonzero : point ≠ 0) :
    let frobenius :=
      Cryptopals.SchoofFrobeniusMatrix.curveTorsionFrobenius
        (K := K) field (-95051) 11279326 19
    Cryptopals.SchoofTraceCRT.incrementalMatchesFrom
      (frobenius (frobenius point) + field • point)
      (frobenius point) 19 0 0 = [8] := by
  classical
  let frobenius :=
    Cryptopals.SchoofFrobeniusMatrix.curveTorsionFrobenius
      (K := K) field (-95051) 11279326 19
  dsimp only
  rw [Cryptopals.SchoofTraceCRT.incrementalMatches_eq_matchingTraces]
  exact published_geometric_trace_scan_singleton point nonzero

/-- The complete projective group-law predicate accepts residue 8 at
    every nonidentity geometric nineteen-torsion point. -/
theorem published_projective_trace_scan_singleton
    {K : Type*} [Field K] [DecidableEq K]
    [Algebra (ZMod field) K] [CharP K field]
    [(Cryptopals.QuadraticTwistCount.shortCurve
      ((-95051 : ℤ) : K) ((11279326 : ℤ) : K)).IsElliptic]
    (x y : K)
    (onCurve : (Cryptopals.QuadraticTwistCount.shortCurve
      ((-95051 : ℤ) : K) ((11279326 : ℤ) : K)).Nonsingular x y)
    (killed : 19 • WeierstrassCurve.Affine.Point.some x y onCurve = 0) :
    Cryptopals.SchoofTraceCRT.matchingTraces 19
      (fun candidate => decide (Cryptopals.SchoofProjective.samePoint
        (Cryptopals.SchoofProjectiveScale.add
          Cryptopals.SchoofPsi5Published.published_two_nonzero
          (Cryptopals.SchoofProjectiveScale.frobeniusTwiceCertified
            (-95051) 11279326 field x y onCurve)
          (Cryptopals.SchoofProjectiveScale.scale
            Cryptopals.SchoofPsi5Published.published_two_nonzero
            (field % 19)
            (Cryptopals.SchoofProjectiveScale.affineCertified
              ((-95051 : ℤ) : K) ((11279326 : ℤ) : K) x y onCurve))).raw
        (Cryptopals.SchoofProjectiveScale.scale
          Cryptopals.SchoofPsi5Published.published_two_nonzero
          candidate
          (Cryptopals.SchoofProjectiveScale.frobeniusCertified
            (-95051) 11279326 field x y onCurve)).raw)) = [8] := by
  let a : K := ((-95051 : ℤ) : K)
  let b : K := ((11279326 : ℤ) : K)
  let point := Cryptopals.SchoofProjectiveScale.affineCertified a b x y onCurve
  let first := Cryptopals.SchoofProjectiveScale.frobeniusCertified
    (-95051) 11279326 field x y onCurve
  let second := Cryptopals.SchoofProjectiveScale.frobeniusTwiceCertified
    (-95051) 11279326 field x y onCurve
  let frobenius := Cryptopals.SchoofFrobeniusPoint.shortCurveFrobenius
    (K := K) (-95051) 11279326 field
  have pointOrder :
      addOrderOf (Cryptopals.SchoofProjectiveScale.decoded point) = 19 := by
    apply Cryptopals.SchoofTraceCRT.prime_torsion_exact_order
      19 (Fact.out : Nat.Prime 19) _
    · simp [point, Cryptopals.SchoofProjectiveScale.decoded_affineCertified]
    · simpa [point, Cryptopals.SchoofProjectiveScale.decoded_affineCertified]
        using killed
  have imageOrder :
      addOrderOf (Cryptopals.SchoofProjectiveScale.decoded first) = 19 := by
    rw [Cryptopals.SchoofProjectiveScale.decoded_frobeniusCertified,
      Cryptopals.SchoofTraceCRT.add_order_preserved_by_injective_map
        frobenius
        (Cryptopals.SchoofFrobeniusPoint.shortCurveFrobenius_injective
          (K := K) (-95051) 11279326 field)]
    exact pointOrder
  have scan :=
    Cryptopals.SchoofPsi19FullScan.group_scan_on_nineteen_torsion
      (WeierstrassCurve.Affine.Point.some x y onCurve) killed
  have scalar :
      field • (Cryptopals.SchoofProjectiveScale.decoded point) =
        17 • (Cryptopals.SchoofProjectiveScale.decoded point) := by
    have reduced := mod_addOrderOf_nsmul
      (Cryptopals.SchoofProjectiveScale.decoded point) field
    have modNineteen : field % 19 = 17 := by decide
    simpa [pointOrder, modNineteen] using reduced.symm
  have equation :
      Cryptopals.SchoofProjectiveScale.decoded second +
        field • Cryptopals.SchoofProjectiveScale.decoded point =
          8 • Cryptopals.SchoofProjectiveScale.decoded first := by
    rw [Cryptopals.SchoofProjectiveScale.decoded_frobeniusTwiceCertified,
      Cryptopals.SchoofProjectiveScale.decoded_frobeniusCertified,
      Cryptopals.SchoofProjectiveScale.decoded_affineCertified]
    have scalarPoint :
        field • WeierstrassCurve.Affine.Point.some x y onCurve =
          17 • WeierstrassCurve.Affine.Point.some x y onCurve := by
      simpa only [point, Cryptopals.SchoofProjectiveScale.decoded_affineCertified]
        using scalar
    rw [scalarPoint]
    exact scan
  exact Cryptopals.SchoofProjectiveScale.certified_trace_scan_singleton
    Cryptopals.SchoofPsi5Published.published_two_nonzero
    19 field 8 point first second pointOrder imageOrder
    (by decide) equation

end Cryptopals.SchoofPsi19TraceSelection
