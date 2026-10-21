import SEAElkiesSourceSamePointTrace

set_option autoImplicit false

/-! The mathematical meaning of the hosts' signed half-scan: test
`[1]P,...,[d]P` and their negatives, where `ell = 2d+1`. Every nonzero
point of the cyclic kernel appears once, so a complete exact comparison
scan has one result and one sign. -/
namespace Cryptopals.SEAElkiesSignedScan

open SEAElkiesCyclicKernel

def signedHalf
    {G : Type*} [AddCommGroup G] (point : G) (d : Nat)
    (candidate : Fin d × Bool) : G :=
  if candidate.2 then halfPoint point d candidate.1
    else -halfPoint point d candidate.1

def signedScalar (d : Nat) (candidate : Fin d × Bool) : Nat :=
  if candidate.2 then candidate.1.val + 1
    else 2 * d + 1 - (candidate.1.val + 1)

theorem signedScalar_range (d : Nat) (candidate : Fin d × Bool) :
    0 < signedScalar d candidate ∧ signedScalar d candidate < 2 * d + 1 := by
  rcases candidate with ⟨i, sign⟩
  cases sign <;> simp [signedScalar] <;> omega

theorem signedHalf_eq_scalar
    {G : Type*} [AddCommGroup G]
    (point : G) (d : Nat) (order : addOrderOf point = 2 * d + 1)
    (candidate : Fin d × Bool) :
    signedHalf point d candidate = signedScalar d candidate • point := by
  rcases candidate with ⟨i, sign⟩
  cases sign with
  | true => rfl
  | false =>
      have complement := complementary_multiples point (2 * d + 1)
        (2 * d + 1 - (i.val + 1)) (i.val + 1) order (by omega)
      simpa [signedHalf, signedScalar, halfPoint] using complement.symm

theorem signedHalf_injective
    {G : Type*} [AddCommGroup G]
    (point : G) (d : Nat) (order : addOrderOf point = 2 * d + 1) :
    Function.Injective (signedHalf point d) := by
  rintro ⟨i, signI⟩ ⟨j, signJ⟩ equal
  cases signI with
  | false =>
      cases signJ with
      | false =>
          have same : halfPoint point d i = halfPoint point d j :=
            neg_inj.mp (by simpa [signedHalf] using equal)
          simp [(half_points_injective point d order) same]
      | true =>
          have opposite : halfPoint point d j =
              -halfPoint point d i := by
            simpa [signedHalf] using equal.symm
          exact (half_point_ne_negative point d order j i opposite).elim
  | true =>
      cases signJ with
      | false =>
          have opposite : halfPoint point d i =
              -halfPoint point d j := by
            simpa [signedHalf] using equal
          exact (half_point_ne_negative point d order i j opposite).elim
      | true =>
          have same : halfPoint point d i = halfPoint point d j := by
            simpa [signedHalf] using equal
          simp [(half_points_injective point d order) same]

theorem signedHalf_unique
    {G : Type*} [AddCommGroup G] [DecidableEq G]
    (point : G) (d : Nat) (order : addOrderOf point = 2 * d + 1)
    (Q : G) (member : Q ∈ AddSubgroup.zmultiples point)
    (nonzero : Q ≠ 0) :
    ∃! candidate : Fin d × Bool, Q = signedHalf point d candidate := by
  obtain ⟨i, same | opposite⟩ :=
    (cyclic_nonzero_iff_half_sign point d order Q).mp ⟨member, nonzero⟩
  · refine ⟨⟨i, true⟩, ?_, ?_⟩
    · simpa [signedHalf] using same
    · intro candidate equality
      have first : Q = signedHalf point d ⟨i, true⟩ := by
        simpa [signedHalf] using same
      exact signedHalf_injective point d order
        (equality.symm.trans first)
  · refine ⟨⟨i, false⟩, ?_, ?_⟩
    · simpa [signedHalf] using opposite
    · intro candidate equality
      have first : Q = signedHalf point d ⟨i, false⟩ := by
        simpa [signedHalf] using opposite
      exact signedHalf_injective point d order
        (equality.symm.trans first)

/-- Any exact Boolean comparison of the Frobenius image against every
positive and negative half-multiple has precisely one successful branch.
The hosts' `matches.Count == 1` rule is therefore justified once their
individual comparisons have the certified meaning. -/
theorem exact_signed_comparisons_have_one_match
    {G : Type*} [AddCommGroup G] [DecidableEq G]
    (point : G) (d : Nat) (order : addOrderOf point = 2 * d + 1)
    (Q : G) (member : Q ∈ AddSubgroup.zmultiples point)
    (nonzero : Q ≠ 0)
    (compare : Fin d × Bool → Bool)
    (exact : ∀ candidate,
      compare candidate = true ↔ Q = signedHalf point d candidate) :
    ∃! candidate : Fin d × Bool, compare candidate = true := by
  obtain ⟨candidate, correct, unique⟩ :=
    signedHalf_unique point d order Q member nonzero
  refine ⟨candidate, (exact candidate).2 correct, ?_⟩
  intro other matched
  exact unique other ((exact other).1 matched)

/-- The complete signed half-scan selects one branch and its host scalar
gives the actual trace residue. The exact comparison premise can be
supplied pointwise by `SameTrace.decoded_iff`. -/
theorem exact_signed_scan_recovers_trace
    (p : Nat) [Fact (Nat.Prime p)]
    (d : Nat) [Fact (Nat.Prime (2 * d + 1))]
    (a b : Int)
    {K : Type} [Field K] [Algebra (ZMod p) K]
    [DecidableEq K] [CharP K p]
    [(Cryptopals.QuadraticTwistCount.shortCurve
      (a : ZMod p) (b : ZMod p)).IsElliptic]
    (point : (Cryptopals.QuadraticTwistCount.shortCurve
      (a : K) (b : K)).Point)
    (order : addOrderOf point = 2 * d + 1)
    (distinct : (p : ZMod (2 * d + 1)) ≠ 0)
    (member : SchoofFrobeniusPoint.shortCurveFrobenius a b p point ∈
      AddSubgroup.zmultiples point)
    (nonzero : SchoofFrobeniusPoint.shortCurveFrobenius a b p point ≠ 0)
    (compare : Fin d × Bool → Bool)
    (exact : ∀ candidate,
      compare candidate = true ↔
        SchoofFrobeniusPoint.shortCurveFrobenius a b p point =
          signedHalf point d candidate) :
    ∃ candidate : Fin d × Bool,
      compare candidate = true ∧
        (∀ other, compare other = true → other = candidate) ∧
        (SchoofGeneralFrobenius.actualTrace p a b : ZMod (2 * d + 1)) =
          (signedScalar d candidate : ZMod (2 * d + 1)) +
            (p : ZMod (2 * d + 1)) /
              (signedScalar d candidate : ZMod (2 * d + 1)) := by
  obtain ⟨candidate, matched, unique⟩ :=
    exact_signed_comparisons_have_one_match point d order
      (SchoofFrobeniusPoint.shortCurveFrobenius a b p point)
      member nonzero compare exact
  refine ⟨candidate, matched, unique, ?_⟩
  have eigen : SchoofFrobeniusPoint.shortCurveFrobenius a b p point =
      (signedScalar d candidate : Int) • point := by
    have same := (exact candidate).1 matched
    rw [signedHalf_eq_scalar point d order candidate] at same
    simpa only [natCast_zsmul] using same
  exact SEAElkiesEigenvalue.short_curve_trace_from_signed_eigenvalue
    p (2 * d + 1) a b point (signedScalar d candidate) order eigen distinct

end Cryptopals.SEAElkiesSignedScan
