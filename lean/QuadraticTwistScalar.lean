import QuadraticTwistProjective

/-! An inductive representation of the exact host x-only ladder on the
    actual scaled quadratic-twist group. -/
namespace Cryptopals.QuadraticTwistScalar

open Cryptopals.MontgomeryLadder
open Cryptopals.QuadraticTwistLadder
open Cryptopals.QuadraticTwistCount
open Cryptopals.QuadraticTwistProjective

variable {K : Type*} [Field K] [Fintype K] [DecidableEq K]

private abbrev TwistPoint (c d : K) :=
  (shortCurve (shortA c * d ^ 2) (shortB c * d ^ 3)).Point

private abbrev ProjectiveState (K : Type*) := (K × K) × (K × K)

def Represents (c d : K)
    [(shortCurve (shortA c * d ^ 2) (shortB c * d ^ 3)).IsElliptic]
    (base : TwistPoint c d) (index : Nat) (state : ProjectiveState K) : Prop :=
  RepresentsTwistPoint c d (index • base) state.1 ∧
    RepresentsTwistPoint c d ((index + 1) • base) state.2

omit [Fintype K] [DecidableEq K] in
theorem base_nonzero (c d baseU : K)
    (base : TwistPoint c d)
    (coordinate : groupU c d base = some baseU) : base ≠ 0 := by
  intro zero
  rw [zero] at coordinate
  simp [groupU, shortGroupX] at coordinate

omit [Fintype K] in
theorem adjacent_difference (c d : K)
    [(shortCurve (shortA c * d ^ 2) (shortB c * d ^ 3)).IsElliptic]
    (base : TwistPoint c d) (index : Nat) :
    index • base - (index + 1) • base = -base := by
  rw [add_nsmul]
  simp only [one_nsmul]
  abel

omit [Fintype K] in
theorem adjacent_difference_u (c d baseU : K)
    [(shortCurve (shortA c * d ^ 2) (shortB c * d ^ 3)).IsElliptic]
    (base : TwistPoint c d) (index : Nat)
    (coordinate : groupU c d base = some baseU) :
    groupU c d (index • base - (index + 1) • base) = some baseU := by
  rw [adjacent_difference c d base index, groupU_neg]
  exact coordinate

omit [Fintype K] in
theorem initial (c d baseU : K)
    [(shortCurve (shortA c * d ^ 2) (shortB c * d ^ 3)).IsElliptic]
    (base : TwistPoint c d)
    (coordinate : groupU c d base = some baseU) :
    Represents c d base 0 ((1, 0), (baseU, 1)) := by
  cases base with
  | zero =>
      simp [groupU, shortGroupX] at coordinate
  | some x y proof =>
      have x_eq : x / d - c = baseU :=
        Option.some.inj (by simpa [groupU, shortGroupX] using coordinate)
      simp [Represents, RepresentsTwistPoint, x_eq]

/-- The exact host swap/update/swap step follows the actual twist group
    schedule for every adjacent scalar pair, including infinity and midpoint. -/
theorem step_x (c d baseU : K)
    [(shortCurve (shortA c * d ^ 2) (shortB c * d ^ 3)).IsElliptic]
    (base : TwistPoint c d) (index : Nat)
    (state : ProjectiveState K) (bit : Bool)
    (d_nonzero : d ≠ 0) (two_nonzero : (2 : K) ≠ 0)
    (baseU_nonzero : baseU ≠ 0)
    (coordinate : groupU c d base = some baseU)
    (valid : Represents c d base index state) :
    let coordinates := ladderStepHost (3 * c) baseU bit state
    let points := abstractStep bit (index • base, (index + 1) • base)
    projectiveX coordinates.1 = groupU c d points.1 ∧
      projectiveX coordinates.2 = groupU c d points.2 := by
  by_cases leftZero : index • base = 0
  · have rightBase : (index + 1) • base = base := by
      rw [add_nsmul, leftZero]
      simp
    obtain ⟨u, v, proof, pointEq, on⟩ :=
      finite_twist_point_as_montgomery c d d_nonzero base
        (Cryptopals.QuadraticTwistScalar.base_nonzero c d baseU base coordinate)
    have uEq : u = baseU := by
      have decoded := coordinate
      rw [pointEq, groupU_scaled_point c d u v d_nonzero proof] at decoded
      exact Option.some.inj decoded
    subst u
    have leftValid : state.1.2 = 0 ∧ state.1.1 ≠ 0 := by
      simpa [Represents, RepresentsTwistPoint, leftZero] using valid.1
    have rightValid : state.2.2 ≠ 0 ∧
        state.2.1 / state.2.2 = baseU := by
      have represented := valid.2
      change RepresentsTwistPoint c d ((index + 1) • base) state.2 at represented
      rw [rightBase, pointEq] at represented
      simpa only [RepresentsTwistPoint,
        decoded_scaled_u c d baseU d_nonzero] using represented
    have shape : state =
        ((state.1.1, 0), (state.2.1, state.2.2)) := by
      ext <;> simp [leftValid.1]
    rw [leftZero, rightBase]
    rw [shape]
    simpa only [pointEq] using
      (twist_ladderStepHost_infinity_left c d baseU
        state.1.1 state.2.1 state.2.2 v bit
        d_nonzero two_nonzero baseU_nonzero leftValid.2
        rightValid.1 rightValid.2 on proof)
  · by_cases rightZero : (index + 1) • base = 0
    · have leftNegative : index • base = -base := by
        have sum : index • base + base = 0 := by
          simpa [add_nsmul] using rightZero
        exact eq_neg_iff_add_eq_zero.mpr sum
      obtain ⟨u, v, proof, pointEq, on⟩ :=
        finite_twist_point_as_montgomery c d d_nonzero
          (index • base) leftZero
      have uEq : u = baseU := by
        have decoded : groupU c d (index • base) = some baseU := by
          rw [leftNegative, groupU_neg]
          exact coordinate
        rw [pointEq, groupU_scaled_point c d u v d_nonzero proof] at decoded
        exact Option.some.inj decoded
      subst u
      have leftValid : state.1.2 ≠ 0 ∧
          state.1.1 / state.1.2 = baseU := by
        have represented := valid.1
        change RepresentsTwistPoint c d (index • base) state.1 at represented
        rw [pointEq] at represented
        simpa only [RepresentsTwistPoint,
          decoded_scaled_u c d baseU d_nonzero] using represented
      have rightValid : state.2.2 = 0 ∧ state.2.1 ≠ 0 := by
        simpa [Represents, RepresentsTwistPoint, rightZero] using valid.2
      have shape : state =
          ((state.1.1, state.1.2), (state.2.1, 0)) := by
        ext <;> simp [rightValid.1]
      rw [shape]
      simpa only [pointEq, rightZero] using
        (twist_ladderStepHost_infinity_right c d baseU
          state.1.1 state.1.2 state.2.1 v bit
          d_nonzero two_nonzero baseU_nonzero leftValid.1
          leftValid.2 rightValid.2 on proof)
    · obtain ⟨u₁, v₁, leftProof, leftPoint, leftOn⟩ :=
        finite_twist_point_as_montgomery c d d_nonzero
          (index • base) leftZero
      obtain ⟨u₂, v₂, rightProof, rightPoint, rightOn⟩ :=
        finite_twist_point_as_montgomery c d d_nonzero
          ((index + 1) • base) rightZero
      have leftValid : state.1.2 ≠ 0 ∧
          state.1.1 / state.1.2 = u₁ := by
        have represented := valid.1
        change RepresentsTwistPoint c d (index • base) state.1 at represented
        rw [leftPoint] at represented
        simpa only [RepresentsTwistPoint,
          decoded_scaled_u c d u₁ d_nonzero] using represented
      have rightValid : state.2.2 ≠ 0 ∧
          state.2.1 / state.2.2 = u₂ := by
        have represented := valid.2
        change RepresentsTwistPoint c d ((index + 1) • base) state.2 at represented
        rw [rightPoint] at represented
        simpa only [RepresentsTwistPoint,
          decoded_scaled_u c d u₂ d_nonzero] using represented
      have difference : groupU c d
          (WeierstrassCurve.Affine.Point.some _ _ leftProof -
            WeierstrassCurve.Affine.Point.some _ _ rightProof) =
              some baseU := by
        simpa only [leftPoint, rightPoint] using
          adjacent_difference_u c d baseU base index coordinate
      simpa only [leftPoint, rightPoint] using
        (twist_ladderStepHost_finite c d baseU
          state.1.1 state.1.2 state.2.1 state.2.2
          u₁ v₁ u₂ v₂ bit d_nonzero two_nonzero baseU_nonzero
          leftValid.1 rightValid.1 leftValid.2 rightValid.2
          leftOn rightOn leftProof rightProof difference)

omit [Fintype K] [DecidableEq K] in
theorem double_nondegenerate (c d : K)
    (point : TwistPoint c d) (coords : K × K)
    (two_nonzero : (2 : K) ≠ 0)
    (nonsingular : (3 * c) ^ 2 ≠ 4)
    (valid : RepresentsTwistPoint c d point coords) :
    (doubleXZ (3 * c) coords).1 ≠ 0 ∨
      (doubleXZ (3 * c) coords).2 ≠ 0 := by
  cases point with
  | zero =>
      have infinity : coords.2 = 0 ∧ coords.1 ≠ 0 := by
        simpa [RepresentsTwistPoint] using valid
      have shape : coords = (coords.1, 0) := Prod.ext rfl infinity.1
      rw [shape]
      exact Or.inl (doubleXZ_infinite_preserved (3 * c)
        coords.1 infinity.2).2
  | some x y proof =>
      have finite : coords.2 ≠ 0 := by
        exact (show coords.2 ≠ 0 ∧
          coords.1 / coords.2 = x / d - c from valid).1
      exact doubleXZ_finite_nondegenerate (3 * c)
        coords.1 coords.2 two_nonzero nonsingular finite

theorem addition_nondegenerate (c d baseU : K)
    [(shortCurve (shortA c * d ^ 2) (shortB c * d ^ 3)).IsElliptic]
    (base : TwistPoint c d) (index : Nat) (state : ProjectiveState K)
    (d_nonzero : d ≠ 0) (two_nonzero : (2 : K) ≠ 0)
    (baseU_nonzero : baseU ≠ 0)
    (coordinate : groupU c d base = some baseU)
    (valid : Represents c d base index state) :
    (differentialAddXZ baseU state.1 state.2).1 ≠ 0 ∨
      (differentialAddXZ baseU state.1 state.2).2 ≠ 0 := by
  by_cases leftZero : index • base = 0
  · have rightBase : (index + 1) • base = base := by
      rw [add_nsmul, leftZero]
      simp
    have leftValid : state.1.2 = 0 ∧ state.1.1 ≠ 0 := by
      simpa [Represents, RepresentsTwistPoint, leftZero] using valid.1
    have rightCoordinate : projectiveX state.2 = some baseU := by
      have represented := valid.2
      change RepresentsTwistPoint c d ((index + 1) • base) state.2 at represented
      rw [rightBase] at represented
      exact ((representsTwistPoint_iff c d base state.2).mp represented).1.trans
        coordinate
    obtain ⟨rightFinite, rightRatio⟩ :=
      projectiveX_eq_some state.2 baseU rightCoordinate
    right
    have output := differentialAddXZ_infinite_left baseU
      state.1.1 state.2.1 state.2.2 baseU_nonzero leftValid.2
      rightFinite rightRatio
    have finite := (projectiveX_eq_some _ baseU output).1
    have shape : (state.1.1, 0) = state.1 :=
      Prod.ext rfl leftValid.1.symm
    rw [shape] at finite
    exact finite
  · by_cases rightZero : (index + 1) • base = 0
    · have leftNegative : index • base = -base := by
        have sum : index • base + base = 0 := by
          simpa [add_nsmul] using rightZero
        exact eq_neg_iff_add_eq_zero.mpr sum
      have rightValid : state.2.2 = 0 ∧ state.2.1 ≠ 0 := by
        simpa [Represents, RepresentsTwistPoint, rightZero] using valid.2
      have leftCoordinate : projectiveX state.1 = some baseU := by
        have represented := valid.1
        change RepresentsTwistPoint c d (index • base) state.1 at represented
        rw [leftNegative] at represented
        have decoded : groupU c d (-base) = some baseU := by
          rw [groupU_neg]
          exact coordinate
        exact ((representsTwistPoint_iff c d (-base) state.1).mp
          represented).1.trans decoded
      obtain ⟨leftFinite, leftRatio⟩ :=
        projectiveX_eq_some state.1 baseU leftCoordinate
      right
      have output := differentialAddXZ_infinite_right baseU
        state.1.1 state.1.2 state.2.1 baseU_nonzero
        leftFinite rightValid.2 leftRatio
      have finite := (projectiveX_eq_some _ baseU output).1
      have shape : (state.2.1, 0) = state.2 :=
        Prod.ext rfl rightValid.1.symm
      rw [shape] at finite
      exact finite
    · obtain ⟨u₁, v₁, leftProof, leftPoint, leftOn⟩ :=
        finite_twist_point_as_montgomery c d d_nonzero
          (index • base) leftZero
      obtain ⟨u₂, v₂, rightProof, rightPoint, _⟩ :=
        finite_twist_point_as_montgomery c d d_nonzero
          ((index + 1) • base) rightZero
      have leftValid : state.1.2 ≠ 0 ∧
          state.1.1 / state.1.2 = u₁ := by
        have represented := valid.1
        change RepresentsTwistPoint c d (index • base) state.1 at represented
        rw [leftPoint] at represented
        simpa only [RepresentsTwistPoint,
          decoded_scaled_u c d u₁ d_nonzero] using represented
      have rightValid : state.2.2 ≠ 0 ∧
          state.2.1 / state.2.2 = u₂ := by
        have represented := valid.2
        change RepresentsTwistPoint c d ((index + 1) • base) state.2 at represented
        rw [rightPoint] at represented
        simpa only [RepresentsTwistPoint,
          decoded_scaled_u c d u₂ d_nonzero] using represented
      have difference : groupU c d
          (WeierstrassCurve.Affine.Point.some _ _ leftProof -
            WeierstrassCurve.Affine.Point.some _ _ rightProof) =
              some baseU := by
        simpa only [leftPoint, rightPoint] using
          adjacent_difference_u c d baseU base index coordinate
      exact twist_finite_differential_nondegenerate c d baseU
        state.1.1 state.1.2 state.2.1 state.2.2
        u₁ v₁ u₂ v₂ d_nonzero two_nonzero baseU_nonzero
        leftValid.1 rightValid.1 leftValid.2 rightValid.2
        leftOn leftProof rightProof difference

theorem step_nondegenerate (c d baseU : K)
    [(shortCurve (shortA c * d ^ 2) (shortB c * d ^ 3)).IsElliptic]
    (base : TwistPoint c d) (index : Nat)
    (state : ProjectiveState K) (bit : Bool)
    (d_nonzero : d ≠ 0) (two_nonzero : (2 : K) ≠ 0)
    (baseU_nonzero : baseU ≠ 0)
    (nonsingular : (3 * c) ^ 2 ≠ 4)
    (coordinate : groupU c d base = some baseU)
    (valid : Represents c d base index state) :
    ((ladderStepHost (3 * c) baseU bit state).1.1 ≠ 0 ∨
      (ladderStepHost (3 * c) baseU bit state).1.2 ≠ 0) ∧
    ((ladderStepHost (3 * c) baseU bit state).2.1 ≠ 0 ∨
      (ladderStepHost (3 * c) baseU bit state).2.2 ≠ 0) := by
  rcases state with ⟨leftCoords, rightCoords⟩
  have leftDouble := double_nondegenerate c d
    (index • base) leftCoords two_nonzero nonsingular valid.1
  have rightDouble := double_nondegenerate c d
    ((index + 1) • base) rightCoords two_nonzero nonsingular valid.2
  have added := addition_nondegenerate c d baseU base index
    (leftCoords, rightCoords) d_nonzero two_nonzero baseU_nonzero
    coordinate valid
  cases bit with
  | false =>
      simpa only [ladderStepHost_branches, Bool.false_eq_true, ite_false]
        using And.intro leftDouble added
  | true =>
      have swapped : differentialAddXZ baseU rightCoords leftCoords =
          differentialAddXZ baseU leftCoords rightCoords :=
        differentialAddXZ_comm baseU rightCoords leftCoords
      simpa only [ladderStepHost_branches, ite_true, swapped]
        using And.intro added rightDouble

theorem step_represents (c d baseU : K)
    [(shortCurve (shortA c * d ^ 2) (shortB c * d ^ 3)).IsElliptic]
    (base : TwistPoint c d) (index : Nat)
    (state : ProjectiveState K) (bit : Bool)
    (d_nonzero : d ≠ 0) (two_nonzero : (2 : K) ≠ 0)
    (baseU_nonzero : baseU ≠ 0)
    (nonsingular : (3 * c) ^ 2 ≠ 4)
    (coordinate : groupU c d base = some baseU)
    (valid : Represents c d base index state) :
    Represents c d base (extendPrefix index bit)
      (ladderStepHost (3 * c) baseU bit state) := by
  have step := step_x c d baseU base index state bit
    d_nonzero two_nonzero baseU_nonzero coordinate valid
  have tracked := abstractStep_tracks_prefix base index bit
  dsimp only at step
  rw [tracked] at step
  obtain ⟨leftValid, rightValid⟩ := step_nondegenerate
    c d baseU base index state bit d_nonzero two_nonzero
    baseU_nonzero nonsingular coordinate valid
  unfold Represents
  constructor
  · exact (representsTwistPoint_iff c d _ _).mpr
      ⟨step.1, leftValid⟩
  · exact (representsTwistPoint_iff c d _ _).mpr
      ⟨step.2, rightValid⟩

/-- Every bit of the executable host-shaped loop represents the matching
    adjacent pair in the actual quadratic-twist elliptic group. -/
theorem fold_represents (c d baseU : K)
    [(shortCurve (shortA c * d ^ 2) (shortB c * d ^ 3)).IsElliptic]
    (base : TwistPoint c d)
    (d_nonzero : d ≠ 0) (two_nonzero : (2 : K) ≠ 0)
    (baseU_nonzero : baseU ≠ 0)
    (nonsingular : (3 * c) ^ 2 ≠ 4)
    (coordinate : groupU c d base = some baseU)
    (bits : List Bool) (index : Nat) (state : ProjectiveState K)
    (valid : Represents c d base index state) :
    Represents c d base (bits.foldl extendPrefix index)
      (bits.foldl (fun state bit => ladderStepHost (3 * c) baseU bit state)
        state) := by
  induction bits generalizing index state with
  | nil => simpa using valid
  | cons bit rest ih =>
      simpa only [List.foldl_cons] using
        ih (extendPrefix index bit)
          (ladderStepHost (3 * c) baseU bit state)
          (step_represents c d baseU base index state bit
            d_nonzero two_nonzero baseU_nonzero nonsingular
            coordinate valid)

/-- Full-width scalar correctness on the actual twist, with no subgroup
    range or midpoint restriction. -/
theorem hostLadderState_represents (c d baseU : K)
    [(shortCurve (shortA c * d ^ 2) (shortB c * d ^ 3)).IsElliptic]
    (base : TwistPoint c d)
    (d_nonzero : d ≠ 0) (two_nonzero : (2 : K) ≠ 0)
    (baseU_nonzero : baseU ≠ 0)
    (nonsingular : (3 * c) ^ 2 ≠ 4)
    (coordinate : groupU c d base = some baseU)
    (scalar width : Nat) (bounded : scalar < 2 ^ width) :
    Represents c d base scalar
      (hostLadderState (3 * c) baseU scalar width) := by
  have run := fold_represents c d baseU base
    d_nonzero two_nonzero baseU_nonzero nonsingular coordinate
    (msbBits scalar width) 0 ((1, 0), (baseU, 1))
    (initial c d baseU base coordinate)
  rw [decode_msbBits_of_lt scalar width bounded] at run
  exact run

theorem hostLadder_projectiveX_matches_group (c d baseU : K)
    [(shortCurve (shortA c * d ^ 2) (shortB c * d ^ 3)).IsElliptic]
    (base : TwistPoint c d)
    (d_nonzero : d ≠ 0) (two_nonzero : (2 : K) ≠ 0)
    (baseU_nonzero : baseU ≠ 0)
    (nonsingular : (3 * c) ^ 2 ≠ 4)
    (coordinate : groupU c d base = some baseU)
    (scalar width : Nat) (bounded : scalar < 2 ^ width) :
    projectiveX (hostLadderState (3 * c) baseU scalar width).1 =
      groupU c d (scalar • base) := by
  have run := hostLadderState_represents c d baseU base
    d_nonzero two_nonzero baseU_nonzero nonsingular coordinate
    scalar width bounded
  exact ((representsTwistPoint_iff c d _ _).mp run.1).1

/-- The host's Fermat decoder yields the actual twist-group u-coordinate,
    including the group identity, for every width-bounded scalar. -/
theorem hostLadderX_matches_twist_group (c d baseU : K)
    [(shortCurve (shortA c * d ^ 2) (shortB c * d ^ 3)).IsElliptic]
    (base : TwistPoint c d)
    (d_nonzero : d ≠ 0) (two_nonzero : (2 : K) ≠ 0)
    (baseU_nonzero : baseU ≠ 0)
    (nonsingular : (3 * c) ^ 2 ≠ 4)
    (coordinate : groupU c d base = some baseU)
    (card_large : 2 < Fintype.card K)
    (scalar width : Nat) (bounded : scalar < 2 ^ width) :
    hostLadderX (3 * c) baseU scalar width =
      (groupU c d (scalar • base)).getD 0 := by
  have decoded := hostLadder_projectiveX_matches_group
    c d baseU base d_nonzero two_nonzero baseU_nonzero
    nonsingular coordinate scalar width bounded
  rw [hostLadderX, hostProjectiveX_correct card_large]
  exact congrArg (fun x : Option K => x.getD 0) decoded

end Cryptopals.QuadraticTwistScalar
