import SchoofTorsionRing
import SchoofProjective
import SchoofComponentSplit
import SchoofSpecialization
import SchoofProjectiveScale

/-! Rootwise refinement of the Schoof hosts' projective operations. Each
coordinate is a low-first polynomial pair `u(x)+v(x)y`, reduced modulo a
division polynomial after arithmetic. The target is Mathlib's quadratic
algebra, without selecting either sign of `y`. -/
namespace Cryptopals.SchoofPairProjective

open Polynomial
open Cryptopals.SchoofTorsionRing
open Cryptopals.SchoofProjective

variable {K : Type*} [Field K] [DecidableEq K]

abbrev RawPoint := Point (Pair K[X])

noncomputable def qadd (psi : K[X]) (left right : Pair K[X]) : Pair K[X] :=
  reducePair psi (add left right)

noncomputable def qneg (value : Pair K[X]) : Pair K[X] :=
  neg value

noncomputable def qsub (psi : K[X]) (left right : Pair K[X]) : Pair K[X] :=
  qadd psi left (qneg right)

noncomputable def qmul (psi f : K[X]) (left right : Pair K[X]) : Pair K[X] :=
  quotientMul psi f left right

noncomputable def qscale (psi f : K[X]) (scalar : Nat)
    (value : Pair K[X]) : Pair K[X] :=
  qmul psi f (constant (C (scalar : K))) value

def specialize (f : K[X]) (x : K) (point : RawPoint (K := K)) :
    Point (QuadraticAlgebra K (f.eval x) 0) :=
  ⟨quadraticAt f x point.x, quadraticAt f x point.y,
    quadraticAt f x point.z⟩

noncomputable def qinfinity : RawPoint (K := K) := ⟨zero, one, zero⟩

omit [DecidableEq K] in
theorem quadraticAt_zero (f : K[X]) (x : K) :
    quadraticAt f x zero = 0 := by
  apply QuadraticAlgebra.ext <;>
    simp [quadraticAt, toQuadratic, coefficientEval, zero,
      QuadraticAlgebra.re_zero, QuadraticAlgebra.im_zero]

omit [DecidableEq K] in
theorem specialize_qinfinity (f : K[X]) (x : K) :
    specialize f x (qinfinity (K := K)) =
      (infinity : Point (QuadraticAlgebra K (f.eval x) 0)) := by
  apply Point.ext <;>
    simp [specialize, qinfinity, infinity, quadraticAt_zero, quadraticAt_one]

omit [DecidableEq K] in
theorem quadraticAt_qadd (psi f : K[X]) (x : K)
    (root : psi.eval x = 0) (left right : Pair K[X]) :
    quadraticAt f x (qadd psi left right) =
      quadraticAt f x left + quadraticAt f x right := by
  apply QuadraticAlgebra.ext <;>
    simp [qadd, quadraticAt, toQuadratic, coefficientEval, reducePair,
      reduce_evaluate psi _ x root, add]

omit [DecidableEq K] in
theorem quadraticAt_qneg (f : K[X]) (x : K) (value : Pair K[X]) :
    quadraticAt f x (qneg value) = -quadraticAt f x value := by
  apply QuadraticAlgebra.ext <;>
    simp [qneg, quadraticAt, toQuadratic, coefficientEval, neg]

omit [DecidableEq K] in
theorem quadraticAt_qsub (psi f : K[X]) (x : K)
    (root : psi.eval x = 0) (left right : Pair K[X]) :
    quadraticAt f x (qsub psi left right) =
      quadraticAt f x left - quadraticAt f x right := by
  rw [qsub, quadraticAt_qadd psi f x root, quadraticAt_qneg]
  rw [sub_eq_add_neg]

omit [DecidableEq K] in
theorem quadraticAt_qmul (psi f : K[X]) (x : K)
    (root : psi.eval x = 0) (left right : Pair K[X]) :
    quadraticAt f x (qmul psi f left right) =
      quadraticAt f x left * quadraticAt f x right :=
  quadraticAt_quotientMul psi f x root left right

omit [DecidableEq K] in
theorem quadraticAt_scalar (f : K[X]) (x : K) (scalar : Nat) :
    quadraticAt f x (constant (C (scalar : K))) =
      (scalar : QuadraticAlgebra K (f.eval x) 0) := by
  apply QuadraticAlgebra.ext <;>
    simp [quadraticAt, toQuadratic, coefficientEval, constant,
      QuadraticAlgebra.re_natCast, QuadraticAlgebra.im_natCast]

omit [DecidableEq K] in
theorem quadraticAt_qscale (psi f : K[X]) (x : K)
    (root : psi.eval x = 0) (scalar : Nat) (value : Pair K[X]) :
    quadraticAt f x (qscale psi f scalar value) =
      (scalar : QuadraticAlgebra K (f.eval x) 0) *
        quadraticAt f x value := by
  rw [qscale, quadraticAt_qmul psi f x root, quadraticAt_scalar]

/-- The exact nonexceptional Jacobian doubling formula over the host pair
ring, with every intermediate reduced modulo `psi`. -/
noncomputable def qdouble (psi f : K[X]) (a : K)
    (point : RawPoint (K := K)) : RawPoint (K := K) :=
  let xx := qmul psi f point.x point.x
  let yy := qmul psi f point.y point.y
  let yyyy := qmul psi f yy yy
  let s := qscale psi f 4 (qmul psi f point.x yy)
  let z2 := qmul psi f point.z point.z
  let m := qadd psi (qscale psi f 3 xx)
    (qmul psi f (constant (C a)) (qmul psi f z2 z2))
  let x3 := qsub psi (qmul psi f m m) (qscale psi f 2 s)
  ⟨x3, qsub psi (qmul psi f m (qsub psi s x3))
      (qscale psi f 8 yyyy),
    qscale psi f 2 (qmul psi f point.y point.z)⟩

omit [DecidableEq K] in
theorem specialize_qdouble (psi f : K[X]) (a x : K)
    (root : psi.eval x = 0) (point : RawPoint (K := K)) :
    specialize f x (qdouble psi f a point) =
      double (quadraticAt f x (constant (C a))) (specialize f x point) := by
  apply Point.ext
  · simp [qdouble, specialize, double, quadraticAt_qadd psi f x root,
      quadraticAt_qsub psi f x root, quadraticAt_qmul psi f x root,
      quadraticAt_qscale psi f x root]
    ring
  · simp [qdouble, specialize, double, quadraticAt_qadd psi f x root,
      quadraticAt_qsub psi f x root, quadraticAt_qmul psi f x root,
      quadraticAt_qscale psi f x root]
    ring
  · simp [qdouble, specialize, double, quadraticAt_qmul psi f x root,
      quadraticAt_qscale psi f x root]
    ring

noncomputable def qdoubleHost (psi f : K[X]) (a : K)
    (point : RawPoint (K := K)) : RawPoint (K := K) := by
  classical
  exact if point.z = zero ∨ point.y = zero then qinfinity
    else qdouble psi f a point

/-- A component's zero-or-unit certificates make the exceptional doubling
    branch agree with the mathematical point branch at this torsion root. -/
theorem specialize_qdoubleHost (psi f : K[X]) (a x : K)
    (root : psi.eval x = 0) (point : RawPoint (K := K))
    (zStable : point.z = zero ↔ quadraticAt f x point.z = 0)
    (yStable : point.y = zero ↔ quadraticAt f x point.y = 0) :
    specialize f x (qdoubleHost psi f a point) =
      doubleHost (quadraticAt f x (constant (C a)))
        (specialize f x point) := by
  classical
  have branchStable :
      (point.z = zero ∨ point.y = zero) ↔
        ((specialize f x point).z = 0 ∨
          (specialize f x point).y = 0) := by
    simpa [specialize] using or_congr zStable yStable
  by_cases branch : point.z = zero ∨ point.y = zero
  · have target := branchStable.mp branch
    simp [qdoubleHost, branch, doubleHost, target,
      specialize_qinfinity]
  · have target := mt branchStable.mpr branch
    simp [qdoubleHost, branch, doubleHost, target,
      specialize_qdouble psi f a x root]

noncomputable def qcrossX (psi f : K[X])
    (left right : RawPoint (K := K)) : Pair K[X] :=
  qsub psi
    (qmul psi f right.x (qmul psi f left.z left.z))
    (qmul psi f left.x (qmul psi f right.z right.z))

noncomputable def qcrossY (psi f : K[X])
    (left right : RawPoint (K := K)) : Pair K[X] :=
  let leftZ2 := qmul psi f left.z left.z
  let rightZ2 := qmul psi f right.z right.z
  qsub psi
    (qmul psi f right.y (qmul psi f left.z leftZ2))
    (qmul psi f left.y (qmul psi f right.z rightZ2))

omit [DecidableEq K] in
theorem quadraticAt_qcrossX (psi f : K[X]) (x : K)
    (root : psi.eval x = 0)
    (left right : RawPoint (K := K)) :
    quadraticAt f x (qcrossX psi f left right) =
      crossX (specialize f x left) (specialize f x right) := by
  simp [qcrossX, crossX, specialize, quadraticAt_qsub psi f x root,
    quadraticAt_qmul psi f x root]
  ring

omit [DecidableEq K] in
theorem quadraticAt_qcrossY (psi f : K[X]) (x : K)
    (root : psi.eval x = 0)
    (left right : RawPoint (K := K)) :
    quadraticAt f x (qcrossY psi f left right) =
      crossY (specialize f x left) (specialize f x right) := by
  simp [qcrossY, crossY, specialize, quadraticAt_qsub psi f x root,
    quadraticAt_qmul psi f x root, pow_succ]
  ring

/-- The host's distinct-point Jacobian formula over reduced pair values. -/
noncomputable def qaddDistinct (psi f : K[X])
    (left right : RawPoint (K := K)) : RawPoint (K := K) :=
  let h := qcrossX psi f left right
  let r := qcrossY psi f left right
  let h2 := qmul psi f h h
  let h3 := qmul psi f h h2
  let rightZ2 := qmul psi f right.z right.z
  let u1h2 := qmul psi f (qmul psi f left.x rightZ2) h2
  let x3 := qsub psi
    (qsub psi (qmul psi f r r) h3) (qscale psi f 2 u1h2)
  ⟨x3,
    qsub psi
      (qmul psi f r (qsub psi u1h2 x3))
      (qmul psi f (qmul psi f left.y
        (qmul psi f right.z rightZ2)) h3),
    qmul psi f (qmul psi f h left.z) right.z⟩

omit [DecidableEq K] in
theorem specialize_qaddDistinct (psi f : K[X]) (x : K)
    (root : psi.eval x = 0)
    (left right : RawPoint (K := K)) :
    specialize f x (qaddDistinct psi f left right) =
      addDistinct (specialize f x left) (specialize f x right) := by
  apply Point.ext
  · simp [qaddDistinct, specialize, addDistinct,
      quadraticAt_qcrossX psi f x root,
      quadraticAt_qcrossY psi f x root,
      quadraticAt_qsub psi f x root,
      quadraticAt_qmul psi f x root,
      quadraticAt_qscale psi f x root, pow_succ]
    ring
  · simp [qaddDistinct, specialize, addDistinct,
      quadraticAt_qcrossX psi f x root,
      quadraticAt_qcrossY psi f x root,
      quadraticAt_qsub psi f x root,
      quadraticAt_qmul psi f x root,
      quadraticAt_qscale psi f x root, pow_succ]
    ring
  · simp [qaddDistinct, specialize, addDistinct,
      quadraticAt_qcrossX psi f x root,
      quadraticAt_qmul psi f x root]

/-- The exact order of the host's exceptional projective addition branches,
    with every coordinate represented as a reduced polynomial pair. -/
noncomputable def qaddHost (psi f : K[X]) (a : K)
    (left right : RawPoint (K := K)) : RawPoint (K := K) := by
  classical
  exact if left.z = zero then right
    else if right.z = zero then left
    else if qcrossX psi f left right = zero then
      if qcrossY psi f left right = zero then qdoubleHost psi f a left
      else qinfinity
    else qaddDistinct psi f left right

/-- Once the component's tested values are certified zero or nonzero at a
    torsion root, its full branch-ordered host adder is the mathematical
    Jacobian adder in the quadratic algebra. -/
theorem specialize_qaddHost (psi f : K[X]) (a x : K)
    (root : psi.eval x = 0)
    (left right : RawPoint (K := K))
    (leftZStable : left.z = zero ↔ quadraticAt f x left.z = 0)
    (rightZStable : right.z = zero ↔ quadraticAt f x right.z = 0)
    (leftYStable : left.y = zero ↔ quadraticAt f x left.y = 0)
    (crossXStable : qcrossX psi f left right = zero ↔
      quadraticAt f x (qcrossX psi f left right) = 0)
    (crossYStable : qcrossY psi f left right = zero ↔
      quadraticAt f x (qcrossY psi f left right) = 0) :
    specialize f x (qaddHost psi f a left right) =
      addHost (quadraticAt f x (constant (C a)))
        (specialize f x left) (specialize f x right) := by
  classical
  have leftZ : left.z = zero ↔ (specialize f x left).z = 0 := by
    simpa [specialize] using leftZStable
  have rightZ : right.z = zero ↔ (specialize f x right).z = 0 := by
    simpa [specialize] using rightZStable
  have crossX : qcrossX psi f left right = zero ↔
      Cryptopals.SchoofProjective.crossX
        (specialize f x left) (specialize f x right) = 0 := by
    rw [← quadraticAt_qcrossX psi f x root]
    exact crossXStable
  have crossY : qcrossY psi f left right = zero ↔
      Cryptopals.SchoofProjective.crossY
        (specialize f x left) (specialize f x right) = 0 := by
    rw [← quadraticAt_qcrossY psi f x root]
    exact crossYStable
  by_cases lz : left.z = zero
  · have target := leftZ.mp lz
    simp [qaddHost, addHost, lz, target]
  · have targetL := mt leftZ.mpr lz
    by_cases rz : right.z = zero
    · have targetR := rightZ.mp rz
      simp [qaddHost, addHost, lz, rz, targetL, targetR]
    · have targetR := mt rightZ.mpr rz
      by_cases hx : qcrossX psi f left right = zero
      · have targetX := crossX.mp hx
        by_cases hy : qcrossY psi f left right = zero
        · have targetY := crossY.mp hy
          simp [qaddHost, addHost, lz, rz, hx, hy,
            targetL, targetR, targetX, targetY,
            specialize_qdoubleHost psi f a x root left
              leftZStable leftYStable]
        · have targetY := mt crossY.mpr hy
          simp [qaddHost, addHost, lz, rz, hx, hy,
            targetL, targetR, targetX, targetY,
            specialize_qinfinity]
      · have targetX := mt crossX.mpr hx
        simp [qaddHost, addHost, lz, rz, hx,
          targetL, targetR, targetX,
          specialize_qaddDistinct psi f x root]

/-- The host equality check phrased with the same zero tests that trigger
    component splitting. -/
noncomputable def qsamePoint (psi f : K[X])
    (left right : RawPoint (K := K)) : Prop := by
  classical
  exact if left.z = zero ∨ right.z = zero then
      left.z = zero ∧ right.z = zero
    else
      qcrossX psi f left right = zero ∧
        qcrossY psi f left right = zero

/-- Stable zero tests make the host's projective equality predicate exact
    at the torsion root, including the point at infinity. -/
theorem qsamePoint_iff_specialize (psi f : K[X]) (x : K)
    (root : psi.eval x = 0)
    (left right : RawPoint (K := K))
    (leftZStable : left.z = zero ↔ quadraticAt f x left.z = 0)
    (rightZStable : right.z = zero ↔ quadraticAt f x right.z = 0)
    (crossXStable : qcrossX psi f left right = zero ↔
      quadraticAt f x (qcrossX psi f left right) = 0)
    (crossYStable : qcrossY psi f left right = zero ↔
      quadraticAt f x (qcrossY psi f left right) = 0) :
    qsamePoint psi f left right ↔
      samePoint (specialize f x left) (specialize f x right) := by
  classical
  have leftZ : left.z = zero ↔ (specialize f x left).z = 0 := by
    simpa [specialize] using leftZStable
  have rightZ : right.z = zero ↔ (specialize f x right).z = 0 := by
    simpa [specialize] using rightZStable
  have crossX : qcrossX psi f left right = zero ↔
      Cryptopals.SchoofProjective.crossX
        (specialize f x left) (specialize f x right) = 0 := by
    rw [← quadraticAt_qcrossX psi f x root]
    exact crossXStable
  have crossY : qcrossY psi f left right = zero ↔
      Cryptopals.SchoofProjective.crossY
        (specialize f x left) (specialize f x right) = 0 := by
    rw [← quadraticAt_qcrossY psi f x root]
    exact crossYStable
  have branchStable : (left.z = zero ∨ right.z = zero) ↔
      ((specialize f x left).z = 0 ∨
        (specialize f x right).z = 0) :=
    or_congr leftZ rightZ
  by_cases branch : left.z = zero ∨ right.z = zero
  · have target := branchStable.mp branch
    simp [qsamePoint, samePoint, target, leftZ, rightZ]
  · have target := mt branchStable.mpr branch
    have targetReversed : ¬(0 = (specialize f x left).z ∨
        0 = (specialize f x right).z) := by
      simpa [eq_comm] using target
    simp [qsamePoint, samePoint, branch, targetReversed,
      crossX, crossY, Cryptopals.SchoofProjective.crossX,
      Cryptopals.SchoofProjective.crossY, eq_comm]
    constructor
    · rintro ⟨hx, hy⟩
      exact ⟨sub_eq_zero.mp hx.symm, sub_eq_zero.mp hy.symm⟩
    · rintro ⟨hx, hy⟩
      exact ⟨(sub_eq_zero.mpr hx).symm, (sub_eq_zero.mpr hy).symm⟩

def StableValue (f : K[X]) (x : K) (value : Pair K[X]) : Prop :=
  value = zero ↔ quadraticAt f x value = 0

omit [DecidableEq K] in
/-- The exact norm-inverse identity checked by the hosts certifies a
    nonzero pair value at every root of the current torsion factor, even
    before either sign of `y` is chosen. -/
theorem stableValue_of_norm_bezout (psi f : K[X]) (x : K)
    (root : psi.eval x = 0) (value : Pair K[X])
    (inverse quotient : K[X])
    (certificate :
      (value.constant ^ 2 - value.timesY ^ 2 * f) * inverse =
        psi * quotient + 1) :
    StableValue f x value := by
  have evaluated := congrArg (Polynomial.eval x) certificate
  simp only [Polynomial.eval_mul, Polynomial.eval_add,
    Polynomial.eval_one, root, zero_mul, zero_add] at evaluated
  have normNonzero :
      (value.constant ^ 2 - value.timesY ^ 2 * f).eval x ≠ 0 := by
    intro normZero
    rw [normZero] at evaluated
    simp at evaluated
  have valueNonzero : quadraticAt f x value ≠ 0 := by
    intro specializedZero
    have constantZero : value.constant.eval x = 0 := by
      have h := congrArg QuadraticAlgebra.re specializedZero
      simpa [quadraticAt, coefficientEval, toQuadratic,
        QuadraticAlgebra.re_zero] using h
    have timesYZero : value.timesY.eval x = 0 := by
      have h := congrArg QuadraticAlgebra.im specializedZero
      simpa [quadraticAt, coefficientEval, toQuadratic,
        QuadraticAlgebra.im_zero] using h
    apply normNonzero
    simp [Polynomial.eval_sub, Polynomial.eval_mul,
      Polynomial.eval_pow, constantZero, timesYZero]
  constructor
  · intro sourceZero
    rw [sourceZero]
    exact quadraticAt_zero f x
  · intro specializedZero
    exact False.elim (valueNonzero specializedZero)

omit [DecidableEq K] in
/-- A checked norm inverse actually makes the quadratic-algebra value a
    unit, so it stays nonzero under every valid `y` specialization. -/
theorem quadraticAt_isUnit_of_norm_bezout (psi f : K[X]) (x : K)
    (root : psi.eval x = 0) (value : Pair K[X])
    (inverse quotient : K[X])
    (certificate :
      (value.constant ^ 2 - value.timesY ^ 2 * f) * inverse =
        psi * quotient + 1) :
    IsUnit (quadraticAt f x value) := by
  have evaluated := congrArg (Polynomial.eval x) certificate
  simp only [Polynomial.eval_mul, Polynomial.eval_add,
    Polynomial.eval_one, root, zero_mul, zero_add] at evaluated
  have normNonzero :
      (value.constant ^ 2 - value.timesY ^ 2 * f).eval x ≠ 0 := by
    intro normZero
    rw [normZero] at evaluated
    simp at evaluated
  apply QuadraticAlgebra.isUnit_iff_norm_isUnit.mpr
  have normMeaning : (quadraticAt f x value).norm =
      (value.constant ^ 2 - value.timesY ^ 2 * f).eval x := by
    simp [QuadraticAlgebra.norm_def, quadraticAt, coefficientEval,
      toQuadratic, Polynomial.eval_sub, Polynomial.eval_mul,
      Polynomial.eval_pow]
    ring
  rw [normMeaning]
  exact isUnit_iff_ne_zero.mpr normNonzero

omit [DecidableEq K] in
/-- A branch value is safe if the host has either found the canonical zero
    pair or checked a Bézout inverse of its norm. -/
theorem stableValue_of_zero_or_norm_bezout (psi f : K[X]) (x : K)
    (root : psi.eval x = 0) (value : Pair K[X])
    (certificate : value = zero ∨
      ∃ inverse quotient : K[X],
        (value.constant ^ 2 - value.timesY ^ 2 * f) * inverse =
          psi * quotient + 1) :
    StableValue f x value := by
  rcases certificate with sourceZero | ⟨inverse, quotient, inverseProof⟩
  · subst value
    simp [StableValue, quadraticAt_zero]
  · exact stableValue_of_norm_bezout psi f x root value inverse
      quotient inverseProof

def StableDouble (f : K[X]) (x : K)
    (point : RawPoint (K := K)) : Prop :=
  StableValue f x point.z ∧ StableValue f x point.y

def StableAdd (psi f : K[X]) (x : K)
    (left right : RawPoint (K := K)) : Prop :=
  StableValue f x left.z ∧ StableValue f x right.z ∧
    StableValue f x left.y ∧
    StableValue f x (qcrossX psi f left right) ∧
    StableValue f x (qcrossY psi f left right)

noncomputable def qscaleLoop (psi f : K[X]) (a : K)
    (scalar : Nat) (acc base : RawPoint (K := K)) : RawPoint (K := K) :=
  if zero : scalar = 0 then acc
  else
    qscaleLoop psi f a (scalar / 2)
      (if scalar % 2 = 1 then qaddHost psi f a acc base else acc)
      (qdoubleHost psi f a base)
termination_by scalar
decreasing_by omega

/-- The same bit schedule over the genuine quadratic algebra. -/
noncomputable def quadraticScaleLoop (f : K[X]) (x a : K)
    (scalar : Nat)
    (acc base : Point (QuadraticAlgebra K (f.eval x) 0)) :
    Point (QuadraticAlgebra K (f.eval x) 0) := by
  classical
  exact if zero : scalar = 0 then acc
    else quadraticScaleLoop f x a (scalar / 2)
      (if scalar % 2 = 1 then
        addHost (quadraticAt f x (constant (C a))) acc base else acc)
      (doubleHost (quadraticAt f x (constant (C a))) base)
termination_by scalar
decreasing_by omega

/-- Sufficient zero tests for one run of the host's bit loop. This currently
    includes some tests behind short-circuited branches; the split controller
    must either certify them or use a finer branch-dependent transcript. -/
noncomputable def LoopStable (psi f : K[X]) (x a : K)
    (scalar : Nat) (acc base : RawPoint (K := K)) : Prop :=
  if zero : scalar = 0 then True
  else
    (if scalar % 2 = 1 then StableAdd psi f x acc base else True) ∧
    StableDouble f x base ∧
    LoopStable psi f x a (scalar / 2)
      (if scalar % 2 = 1 then qaddHost psi f a acc base else acc)
      (qdoubleHost psi f a base)
termination_by scalar
decreasing_by omega

def CheckedValue (psi f : K[X]) (value : Pair K[X]) : Prop :=
  value = zero ∨
    ∃ inverse quotient : K[X],
      (value.constant ^ 2 - value.timesY ^ 2 * f) * inverse =
        psi * quotient + 1

omit [DecidableEq K] in
/-- A checked branch value is zero or invertible in the quadratic algebra
    at every root of the current torsion factor. -/
theorem checkedValue_quadratic_zero_or_unit (psi f : K[X]) (x : K)
    (root : psi.eval x = 0) (value : Pair K[X])
    (checked : CheckedValue psi f value) :
    quadraticAt f x value = 0 ∨ IsUnit (quadraticAt f x value) := by
  rcases checked with sourceZero | ⟨inverse, quotient, certificate⟩
  · left
    rw [sourceZero]
    exact quadraticAt_zero f x
  · exact Or.inr (quadraticAt_isUnit_of_norm_bezout psi f x root
      value inverse quotient certificate)

omit [DecidableEq K] in
/-- The same certificate fixes a zero test for either square-root sign.
    This is the field-point bridge used by the projective operations. -/
theorem checkedValue_field_zero_iff (psi f : K[X]) (x y : K)
    (root : psi.eval x = 0) (curveEquation : y * y = f.eval x)
    (value : Pair K[X]) (checked : CheckedValue psi f value) :
    evaluateAt x y value = 0 ↔ value = zero := by
  let hom := quadraticEvaluationHom (f.eval x) y curveEquation
  have quadraticStable := Cryptopals.SchoofSpecialization.zero_stable_of_zero_or_unit
    hom (quadraticAt f x value)
    (checkedValue_quadratic_zero_or_unit psi f x root value checked)
  have sourceStable := stableValue_of_zero_or_norm_bezout psi f x root value checked
  rw [← evaluateAt_via_quadratic f x y curveEquation value]
  exact quadraticStable.trans sourceStable.symm

omit [DecidableEq K] in
/-- The hosts invert a reduced norm. Restoring the discarded multiple of
    the modulus turns that checked identity into the full norm certificate
    required by the trajectory proof. -/
theorem checkedValue_of_reduced_norm_inverse (psi f : K[X])
    (value : Pair K[X]) (reducedNorm inverse quotient : K[X])
    (normMeaning : reducedNorm =
      (value.constant ^ 2 - value.timesY ^ 2 * f) %ₘ psi)
    (certificate : reducedNorm * inverse = psi * quotient + 1) :
    CheckedValue psi f value := by
  let norm : K[X] := value.constant ^ 2 - value.timesY ^ 2 * f
  have restore : norm = norm %ₘ psi + psi * (norm /ₘ psi) := by
    rw [Polynomial.modByMonic_eq_sub_mul_div]
    ring
  right
  refine ⟨inverse, quotient + (norm /ₘ psi) * inverse, ?_⟩
  change norm * inverse = _
  calc
    norm * inverse =
        (norm %ₘ psi) * inverse +
          psi * ((norm /ₘ psi) * inverse) := by
      nth_rewrite 1 [restore]
      ring
    _ = reducedNorm * inverse + psi * ((norm /ₘ psi) * inverse) := by
      rw [normMeaning]
    _ = psi * (quotient + (norm /ₘ psi) * inverse) + 1 := by
      rw [certificate]
      ring

omit [DecidableEq K] in
/-- The literal low-first array Bézout check implies the branch certificate
    used by the projective scalar loop. -/
theorem checkedValue_of_array_norm_inverse (psi f : K[X])
    (value : Pair K[X])
    (modulusLow reducedNorm inverse quotient : List K)
    (modulusMeaning : fromCoefficients modulusLow = psi)
    (normMeaning : fromCoefficients reducedNorm =
      (value.constant ^ 2 - value.timesY ^ 2 * f) %ₘ psi)
    (certificate : multiplyCoefficientLists reducedNorm inverse =
      addCoefficientLists
        (multiplyCoefficientLists modulusLow quotient) [1]) :
    CheckedValue psi f value := by
  have polynomial := SchoofComponentSplit.coefficient_bezout_certificate
    modulusLow reducedNorm inverse quotient certificate
  rw [modulusMeaning] at polynomial
  exact checkedValue_of_reduced_norm_inverse psi f value
    (fromCoefficients reducedNorm) (fromCoefficients inverse)
    (fromCoefficients quotient) normMeaning polynomial

def CheckedDouble (psi f : K[X])
    (point : RawPoint (K := K)) : Prop :=
  CheckedValue psi f point.z ∧ CheckedValue psi f point.y

def CheckedAdd (psi f : K[X])
    (left right : RawPoint (K := K)) : Prop :=
  CheckedValue psi f left.z ∧ CheckedValue psi f right.z ∧
    CheckedValue psi f left.y ∧
    CheckedValue psi f (qcrossX psi f left right) ∧
    CheckedValue psi f (qcrossY psi f left right)

/-- A sufficient zero/inverse transcript for one run of the host scalar loop.
    It conservatively includes some short-circuited branch tests. -/
noncomputable def RunCertificates (psi f : K[X]) (a : K)
    (scalar : Nat) (acc base : RawPoint (K := K)) : Prop :=
  if zero : scalar = 0 then True
  else
    (if scalar % 2 = 1 then CheckedAdd psi f acc base else True) ∧
    CheckedDouble psi f base ∧
    RunCertificates psi f a (scalar / 2)
      (if scalar % 2 = 1 then qaddHost psi f a acc base else acc)
      (qdoubleHost psi f a base)
termination_by scalar
decreasing_by omega

omit [DecidableEq K] in
theorem runCertificates_stable (psi f : K[X]) (a x : K)
    (root : psi.eval x = 0)
    (scalar : Nat) (acc base : RawPoint (K := K))
    (checked : RunCertificates psi f a scalar acc base) :
    LoopStable psi f x a scalar acc base := by
  induction scalar using Nat.strong_induction_on generalizing acc base with
  | h scalar ih =>
      classical
      by_cases empty : scalar = 0
      · subst scalar
        simp [LoopStable]
      · have smaller : scalar / 2 < scalar := by omega
        have steps :
            (if scalar % 2 = 1 then CheckedAdd psi f acc base else True) ∧
            CheckedDouble psi f base ∧
            RunCertificates psi f a (scalar / 2)
              (if scalar % 2 = 1 then qaddHost psi f a acc base else acc)
              (qdoubleHost psi f a base) := by
          rw [RunCertificates, dite_eq_right empty] at checked
          exact checked
        rw [LoopStable, dite_eq_right empty]
        constructor
        · by_cases bit : scalar % 2 = 1
          · have tests : CheckedAdd psi f acc base := by
              simpa only [bit, ite_true] using steps.1
            simp only [bit, ite_true]
            exact ⟨stableValue_of_zero_or_norm_bezout psi f x root acc.z tests.1,
              stableValue_of_zero_or_norm_bezout psi f x root base.z tests.2.1,
              stableValue_of_zero_or_norm_bezout psi f x root acc.y tests.2.2.1,
              stableValue_of_zero_or_norm_bezout psi f x root
                (qcrossX psi f acc base) tests.2.2.2.1,
              stableValue_of_zero_or_norm_bezout psi f x root
                (qcrossY psi f acc base) tests.2.2.2.2⟩
          · simp [bit]
        constructor
        · exact ⟨stableValue_of_zero_or_norm_bezout psi f x root
              base.z steps.2.1.1,
            stableValue_of_zero_or_norm_bezout psi f x root
              base.y steps.2.1.2⟩
        · exact ih (scalar / 2) smaller _ _ steps.2.2

/-- The entire source-shaped scalar loop commutes with specialization at a
    torsion root when its sufficient branch tests are certified. -/
theorem specialize_qscaleLoop (psi f : K[X]) (a x : K)
    (root : psi.eval x = 0)
    (scalar : Nat) (acc base : RawPoint (K := K))
    (stable : LoopStable psi f x a scalar acc base) :
    specialize f x (qscaleLoop psi f a scalar acc base) =
      quadraticScaleLoop f x a scalar
        (specialize f x acc) (specialize f x base) := by
  induction scalar using Nat.strong_induction_on generalizing acc base with
  | h scalar ih =>
      classical
      by_cases empty : scalar = 0
      · subst scalar
        simp [qscaleLoop, quadraticScaleLoop, specialize]
      · have smaller : scalar / 2 < scalar := by omega
        have steps :
            (if scalar % 2 = 1 then StableAdd psi f x acc base else True) ∧
            StableDouble f x base ∧
            LoopStable psi f x a (scalar / 2)
              (if scalar % 2 = 1 then qaddHost psi f a acc base else acc)
              (qdoubleHost psi f a base) := by
          rw [LoopStable, dite_eq_right empty] at stable
          exact stable
        have nextBase :
            specialize f x (qdoubleHost psi f a base) =
              doubleHost (quadraticAt f x (constant (C a)))
                (specialize f x base) :=
          specialize_qdoubleHost psi f a x root base
            steps.2.1.1 steps.2.1.2
        have nextAcc :
            specialize f x
              (if scalar % 2 = 1 then qaddHost psi f a acc base else acc) =
              (if scalar % 2 = 1 then
                addHost (quadraticAt f x (constant (C a)))
                  (specialize f x acc) (specialize f x base)
                else specialize f x acc) := by
          by_cases bit : scalar % 2 = 1
          · have tests : StableAdd psi f x acc base := by
              simpa only [bit, ite_true] using steps.1
            simp only [bit, ite_true]
            exact specialize_qaddHost psi f a x root acc base
              tests.1 tests.2.1 tests.2.2.1 tests.2.2.2.1
              tests.2.2.2.2
          · simp [bit]
        rw [qscaleLoop, dite_eq_right empty,
          quadraticScaleLoop, dite_eq_right empty]
        rw [ih (scalar / 2) smaller _ _ steps.2.2,
          nextAcc, nextBase]

noncomputable def qscalePoint (psi f : K[X]) (a : K)
    (scalar : Nat) (base : RawPoint (K := K)) : RawPoint (K := K) :=
  qscaleLoop psi f a scalar qinfinity base

/-- Starting with the host's infinity accumulator, the entire pair-valued
    scalar computation agrees with the quadratic-algebra Jacobian loop. -/
theorem specialize_qscalePoint (psi f : K[X]) (a x : K)
    (root : psi.eval x = 0)
    (scalar : Nat) (base : RawPoint (K := K))
    (stable : LoopStable psi f x a scalar qinfinity base) :
    specialize f x (qscalePoint psi f a scalar base) =
      quadraticScaleLoop f x a scalar
        (infinity : Point (QuadraticAlgebra K (f.eval x) 0))
        (specialize f x base) := by
  rw [qscalePoint, specialize_qscaleLoop psi f a x root scalar
    qinfinity base stable, specialize_qinfinity]

/-- Checked zero/inverse transcripts are sufficient for the entire
    infinity-initialized host-shaped scalar computation. -/
theorem specialize_qscalePoint_of_certificates (psi f : K[X]) (a x : K)
    (root : psi.eval x = 0)
    (scalar : Nat) (base : RawPoint (K := K))
    (checked : RunCertificates psi f a scalar qinfinity base) :
    specialize f x (qscalePoint psi f a scalar base) =
      quadraticScaleLoop f x a scalar
        (infinity : Point (QuadraticAlgebra K (f.eval x) 0))
        (specialize f x base) := by
  exact specialize_qscalePoint psi f a x root scalar base
    (runCertificates_stable psi f a x root scalar qinfinity base checked)

/-- Direct field specialization of a host pair point at a chosen curve root. -/
def fieldSpecialize (x y : K) (point : RawPoint (K := K)) : Point K :=
  ⟨evaluateAt x y point.x, evaluateAt x y point.y,
    evaluateAt x y point.z⟩

omit [DecidableEq K] in
theorem fieldSpecialize_qinfinity (x y : K) :
    fieldSpecialize x y (qinfinity (K := K)) = infinity := by
  apply Point.ext <;>
    simp [fieldSpecialize, qinfinity, infinity, evaluateAt, one, zero]

omit [DecidableEq K] in
theorem map_specialize (f : K[X]) (x y : K)
    (curveEquation : y * y = f.eval x) (point : RawPoint (K := K)) :
    mapPoint (quadraticEvaluationHom (f.eval x) y curveEquation)
      (specialize f x point) = fieldSpecialize x y point := by
  apply Point.ext <;>
    simp [mapPoint, specialize, fieldSpecialize, quadraticAt,
      evaluateAt_via_quadratic f x y curveEquation]

omit [DecidableEq K] in
theorem map_quadratic_scalar (f : K[X]) (a x y : K)
    (curveEquation : y * y = f.eval x) :
    quadraticEvaluationHom (f.eval x) y curveEquation
      (quadraticAt f x (constant (C a))) = a := by
  simp [quadraticAt, coefficientEval, toQuadratic, constant,
    quadraticEvaluationHom, QuadraticAlgebra.lift]

noncomputable def fieldScaleLoop (a : K) (scalar : Nat)
    (acc base : Point K) : Point K :=
  if zero : scalar = 0 then acc
  else fieldScaleLoop a (scalar / 2)
    (if scalar % 2 = 1 then addHost a acc base else acc)
    (doubleHost a base)
termination_by scalar
decreasing_by omega

/-- At a certified torsion root, the source doubling branch specializes
    through either chosen square root to the actual field formula. -/
theorem fieldSpecialize_qdoubleHost (psi f : K[X]) (a x y : K)
    (root : psi.eval x = 0) (curveEquation : y * y = f.eval x)
    (point : RawPoint (K := K)) (checked : CheckedDouble psi f point) :
    fieldSpecialize x y (qdoubleHost psi f a point) =
      doubleHost a (fieldSpecialize x y point) := by
  let hom := quadraticEvaluationHom (f.eval x) y curveEquation
  have quadratic := specialize_qdoubleHost psi f a x root point
    (stableValue_of_zero_or_norm_bezout psi f x root point.z checked.1)
    (stableValue_of_zero_or_norm_bezout psi f x root point.y checked.2)
  have zUnit := checkedValue_quadratic_zero_or_unit psi f x root point.z checked.1
  have yUnit := checkedValue_quadratic_zero_or_unit psi f x root point.y checked.2
  have mapped := Cryptopals.SchoofSpecialization.map_doubleHost hom
    (quadraticAt f x (constant (C a))) (specialize f x point)
    (Cryptopals.SchoofSpecialization.zero_stable_of_zero_or_unit hom _ zUnit)
    (Cryptopals.SchoofSpecialization.zero_stable_of_zero_or_unit hom _ yUnit)
  rw [← map_specialize f x y curveEquation, quadratic,
    mapped, map_quadratic_scalar f a x y curveEquation,
    map_specialize f x y curveEquation]

/-- All five certified branch tests commute with specialization of the
    complete Jacobian addition formula to a field point. -/
theorem fieldSpecialize_qaddHost (psi f : K[X]) (a x y : K)
    (root : psi.eval x = 0) (curveEquation : y * y = f.eval x)
    (left right : RawPoint (K := K)) (checked : CheckedAdd psi f left right) :
    fieldSpecialize x y (qaddHost psi f a left right) =
      addHost a (fieldSpecialize x y left) (fieldSpecialize x y right) := by
  let hom := quadraticEvaluationHom (f.eval x) y curveEquation
  have quadratic := specialize_qaddHost psi f a x root left right
    (stableValue_of_zero_or_norm_bezout psi f x root left.z checked.1)
    (stableValue_of_zero_or_norm_bezout psi f x root right.z checked.2.1)
    (stableValue_of_zero_or_norm_bezout psi f x root left.y checked.2.2.1)
    (stableValue_of_zero_or_norm_bezout psi f x root
      (qcrossX psi f left right) checked.2.2.2.1)
    (stableValue_of_zero_or_norm_bezout psi f x root
      (qcrossY psi f left right) checked.2.2.2.2)
  have crossXCert : crossX (specialize f x left) (specialize f x right) = 0 ∨
      IsUnit (crossX (specialize f x left) (specialize f x right)) := by
    rw [← quadraticAt_qcrossX psi f x root]
    exact checkedValue_quadratic_zero_or_unit psi f x root _ checked.2.2.2.1
  have crossYCert : crossY (specialize f x left) (specialize f x right) = 0 ∨
      IsUnit (crossY (specialize f x left) (specialize f x right)) := by
    rw [← quadraticAt_qcrossY psi f x root]
    exact checkedValue_quadratic_zero_or_unit psi f x root _ checked.2.2.2.2
  have mapped := Cryptopals.SchoofSpecialization.map_addHost_of_zero_or_unit
    hom (quadraticAt f x (constant (C a)))
    (specialize f x left) (specialize f x right)
    (checkedValue_quadratic_zero_or_unit psi f x root left.z checked.1)
    (checkedValue_quadratic_zero_or_unit psi f x root right.z checked.2.1)
    (checkedValue_quadratic_zero_or_unit psi f x root left.y checked.2.2.1)
    crossXCert crossYCert
  rw [← map_specialize f x y curveEquation, quadratic,
    mapped, map_quadratic_scalar f a x y curveEquation,
    map_specialize f x y curveEquation,
    map_specialize f x y curveEquation]

def CheckedSame (psi f : K[X])
    (left right : RawPoint (K := K)) : Prop :=
  CheckedValue psi f left.z ∧ CheckedValue psi f right.z ∧
    CheckedValue psi f (qcrossX psi f left right) ∧
    CheckedValue psi f (qcrossY psi f left right)

omit [DecidableEq K] in
/-- The two projective cross differences used by the source equality test
    evaluate to the ordinary field Jacobian cross differences. -/
theorem fieldSpecialize_qcrossX (psi f : K[X]) (x y : K)
    (root : psi.eval x = 0) (curveEquation : y * y = f.eval x)
    (left right : RawPoint (K := K)) :
    evaluateAt x y (qcrossX psi f left right) =
      crossX (fieldSpecialize x y left) (fieldSpecialize x y right) := by
  rw [← evaluateAt_via_quadratic f x y curveEquation]
  change quadraticEvaluationHom (f.eval x) y curveEquation
    (quadraticAt f x (qcrossX psi f left right)) = _
  rw [quadraticAt_qcrossX psi f x root,
    Cryptopals.SchoofSpecialization.map_crossX
      (quadraticEvaluationHom (f.eval x) y curveEquation)]
  rw [map_specialize f x y curveEquation,
    map_specialize f x y curveEquation]

omit [DecidableEq K] in
theorem fieldSpecialize_qcrossY (psi f : K[X]) (x y : K)
    (root : psi.eval x = 0) (curveEquation : y * y = f.eval x)
    (left right : RawPoint (K := K)) :
    evaluateAt x y (qcrossY psi f left right) =
      crossY (fieldSpecialize x y left) (fieldSpecialize x y right) := by
  rw [← evaluateAt_via_quadratic f x y curveEquation]
  change quadraticEvaluationHom (f.eval x) y curveEquation
    (quadraticAt f x (qcrossY psi f left right)) = _
  rw [quadraticAt_qcrossY psi f x root,
    Cryptopals.SchoofSpecialization.map_crossY
      (quadraticEvaluationHom (f.eval x) y curveEquation)]
  rw [map_specialize f x y curveEquation,
    map_specialize f x y curveEquation]

/-- A checked source equality comparison has exactly the field-point truth
    value, including the infinity branch. -/
theorem qsamePoint_iff_fieldSpecialize (psi f : K[X]) (x y : K)
    (root : psi.eval x = 0) (curveEquation : y * y = f.eval x)
    (left right : RawPoint (K := K))
    (checked : CheckedSame psi f left right) :
    qsamePoint psi f left right ↔
      samePoint (fieldSpecialize x y left) (fieldSpecialize x y right) := by
  classical
  have leftZ : left.z = zero ↔ (fieldSpecialize x y left).z = 0 := by
    simpa [fieldSpecialize] using
      (checkedValue_field_zero_iff psi f x y root curveEquation
        left.z checked.1).symm
  have rightZ : right.z = zero ↔ (fieldSpecialize x y right).z = 0 := by
    simpa [fieldSpecialize] using
      (checkedValue_field_zero_iff psi f x y root curveEquation
        right.z checked.2.1).symm
  have crossXStable : qcrossX psi f left right = zero ↔
      crossX (fieldSpecialize x y left) (fieldSpecialize x y right) = 0 := by
    rw [← fieldSpecialize_qcrossX psi f x y root curveEquation]
    exact (checkedValue_field_zero_iff psi f x y root curveEquation
      _ checked.2.2.1).symm
  have crossYStable : qcrossY psi f left right = zero ↔
      crossY (fieldSpecialize x y left) (fieldSpecialize x y right) = 0 := by
    rw [← fieldSpecialize_qcrossY psi f x y root curveEquation]
    exact (checkedValue_field_zero_iff psi f x y root curveEquation
      _ checked.2.2.2).symm
  have branchStable : (left.z = zero ∨ right.z = zero) ↔
      ((fieldSpecialize x y left).z = 0 ∨
        (fieldSpecialize x y right).z = 0) :=
    or_congr leftZ rightZ
  by_cases branch : left.z = zero ∨ right.z = zero
  · have target := branchStable.mp branch
    simp [qsamePoint, samePoint, target, leftZ, rightZ]
  · have target := mt branchStable.mpr branch
    have targetReversed : ¬(0 = (fieldSpecialize x y left).z ∨
        0 = (fieldSpecialize x y right).z) := by
      simpa [eq_comm] using target
    simp [qsamePoint, samePoint, branch, targetReversed,
      crossXStable, crossYStable, Cryptopals.SchoofProjective.crossX,
      Cryptopals.SchoofProjective.crossY, eq_comm]
    constructor
    · rintro ⟨hx, hy⟩
      exact ⟨sub_eq_zero.mp hx.symm, sub_eq_zero.mp hy.symm⟩
    · rintro ⟨hx, hy⟩
      exact ⟨(sub_eq_zero.mpr hx).symm, (sub_eq_zero.mpr hy).symm⟩

/-- For certified curve points, the checked source comparison is exactly
    equality of decoded Mathlib group points. -/
theorem qsamePoint_iff_decoded (psi f : K[X]) (a b x y : K)
    (root : psi.eval x = 0) (curveEquation : y * y = f.eval x)
    (left right : RawPoint (K := K))
    (certifiedLeft certifiedRight :
      Cryptopals.SchoofProjectiveScale.Certified a b)
    (leftMeaning : fieldSpecialize x y left = certifiedLeft.raw)
    (rightMeaning : fieldSpecialize x y right = certifiedRight.raw)
    (checked : CheckedSame psi f left right) :
    qsamePoint psi f left right ↔
      Cryptopals.SchoofProjectiveScale.decoded certifiedLeft =
        Cryptopals.SchoofProjectiveScale.decoded certifiedRight := by
  rw [qsamePoint_iff_fieldSpecialize psi f x y root curveEquation
    left right checked, leftMeaning, rightMeaning]
  exact Cryptopals.SchoofProjectiveGroup.samePoint_iff_decode_eq
    a b certifiedLeft.raw certifiedRight.raw
    certifiedLeft.onCurve certifiedRight.onCurve

/-- The checked source transcript refines the entire bitwise scalar loop
    at an actual point for either square-root sign. -/
theorem fieldSpecialize_qscaleLoop (psi f : K[X]) (a x y : K)
    (root : psi.eval x = 0) (curveEquation : y * y = f.eval x)
    (scalar : Nat) (acc base : RawPoint (K := K))
    (checked : RunCertificates psi f a scalar acc base) :
    fieldSpecialize x y (qscaleLoop psi f a scalar acc base) =
      fieldScaleLoop a scalar
        (fieldSpecialize x y acc) (fieldSpecialize x y base) := by
  induction scalar using Nat.strong_induction_on generalizing acc base with
  | h scalar ih =>
      classical
      by_cases empty : scalar = 0
      · subst scalar
        simp [qscaleLoop, fieldScaleLoop]
      · have smaller : scalar / 2 < scalar := by omega
        have steps :
            (if scalar % 2 = 1 then CheckedAdd psi f acc base else True) ∧
            CheckedDouble psi f base ∧
            RunCertificates psi f a (scalar / 2)
              (if scalar % 2 = 1 then qaddHost psi f a acc base else acc)
              (qdoubleHost psi f a base) := by
          rw [RunCertificates, dite_eq_right empty] at checked
          exact checked
        have nextBase :
            fieldSpecialize x y (qdoubleHost psi f a base) =
              doubleHost a (fieldSpecialize x y base) :=
          fieldSpecialize_qdoubleHost psi f a x y root curveEquation
            base steps.2.1
        have nextAcc :
            fieldSpecialize x y
              (if scalar % 2 = 1 then qaddHost psi f a acc base else acc) =
              (if scalar % 2 = 1 then
                addHost a (fieldSpecialize x y acc) (fieldSpecialize x y base)
                else fieldSpecialize x y acc) := by
          by_cases bit : scalar % 2 = 1
          · have tests : CheckedAdd psi f acc base := by
              simpa only [bit, ite_true] using steps.1
            simp only [bit, ite_true]
            exact fieldSpecialize_qaddHost psi f a x y root curveEquation
              acc base tests
          · simp [bit]
        rw [qscaleLoop, dite_eq_right empty,
          fieldScaleLoop, dite_eq_right empty]
        rw [ih (scalar / 2) smaller _ _ steps.2.2,
          nextAcc, nextBase]

/-- The infinity-initialized host scalar algorithm is equal to the field
    Jacobian loop at each certified torsion root and either valid `y`. -/
theorem fieldSpecialize_qscalePoint (psi f : K[X]) (a x y : K)
    (root : psi.eval x = 0) (curveEquation : y * y = f.eval x)
    (scalar : Nat) (base : RawPoint (K := K))
    (checked : RunCertificates psi f a scalar qinfinity base) :
    fieldSpecialize x y (qscalePoint psi f a scalar base) =
      fieldScaleLoop a scalar (infinity : Point K)
        (fieldSpecialize x y base) := by
  rw [qscalePoint,
    fieldSpecialize_qscaleLoop psi f a x y root curveEquation
      scalar qinfinity base checked]
  simp [fieldSpecialize, qinfinity, infinity, evaluateAt,
    one, zero]

/-- The field loop is definitionally the raw-point projection of the
    certified Jacobian loop once its starting points carry curve proofs. -/
theorem fieldScaleLoop_eq_certified_raw (a b : K)
    [(Cryptopals.QuadraticTwistCount.shortCurve a b).IsElliptic]
    (twoNonzero : (2 : K) ≠ 0) (scalar : Nat)
    (acc base : Cryptopals.SchoofProjectiveScale.Certified a b) :
    fieldScaleLoop a scalar acc.raw base.raw =
      (Cryptopals.SchoofProjectiveScale.scaleLoop twoNonzero
        scalar acc base).raw := by
  induction scalar using Nat.strong_induction_on generalizing acc base with
  | h scalar ih =>
      classical
      by_cases empty : scalar = 0
      · subst scalar
        simp [fieldScaleLoop, Cryptopals.SchoofProjectiveScale.scaleLoop]
      · have smaller : scalar / 2 < scalar := by omega
        rw [fieldScaleLoop, dite_eq_right empty,
          Cryptopals.SchoofProjectiveScale.scaleLoop, ite_eq_right empty]
        by_cases bit : scalar % 2 = 1
        · simpa [bit, Cryptopals.SchoofProjectiveScale.add,
            Cryptopals.SchoofProjectiveScale.double] using
            ih (scalar / 2) smaller
              (Cryptopals.SchoofProjectiveScale.add twoNonzero acc base)
              (Cryptopals.SchoofProjectiveScale.double twoNonzero base)
        · simpa [bit, Cryptopals.SchoofProjectiveScale.double] using
            ih (scalar / 2) smaller acc
              (Cryptopals.SchoofProjectiveScale.double twoNonzero base)

/-- A checked host pair-scalar run reaches exactly the raw point of the
    certified group loop at a genuine curve point. -/
theorem fieldSpecialize_qscalePoint_eq_certified_raw
    (psi f : K[X]) (a b x y : K)
    [(Cryptopals.QuadraticTwistCount.shortCurve a b).IsElliptic]
    (twoNonzero : (2 : K) ≠ 0)
    (root : psi.eval x = 0) (curveEquation : y * y = f.eval x)
    (scalar : Nat) (base : RawPoint (K := K))
    (certifiedBase : Cryptopals.SchoofProjectiveScale.Certified a b)
    (baseMeaning : fieldSpecialize x y base = certifiedBase.raw)
    (checked : RunCertificates psi f a scalar qinfinity base) :
    fieldSpecialize x y (qscalePoint psi f a scalar base) =
      (Cryptopals.SchoofProjectiveScale.scale twoNonzero
        scalar certifiedBase).raw := by
  rw [fieldSpecialize_qscalePoint psi f a x y root curveEquation
    scalar base checked, baseMeaning]
  simpa [Cryptopals.SchoofProjectiveScale.scale,
    Cryptopals.SchoofProjectiveScale.zero] using
    fieldScaleLoop_eq_certified_raw a b twoNonzero scalar
      (Cryptopals.SchoofProjectiveScale.zero a b) certifiedBase

/-- Consequently the checked pair computation denotes the expected scalar
    multiple in Mathlib's elliptic-curve group, once its base point is
    certified on the curve. -/
theorem decoded_fieldSpecialize_qscalePoint
    (psi f : K[X]) (a b x y : K)
    [(Cryptopals.QuadraticTwistCount.shortCurve a b).IsElliptic]
    (twoNonzero : (2 : K) ≠ 0)
    (root : psi.eval x = 0) (curveEquation : y * y = f.eval x)
    (scalar : Nat) (base : RawPoint (K := K))
    (certifiedBase : Cryptopals.SchoofProjectiveScale.Certified a b)
    (baseMeaning : fieldSpecialize x y base = certifiedBase.raw)
    (checked : RunCertificates psi f a scalar qinfinity base) :
    ∃ onCurve : ∀ _h : (fieldSpecialize x y
        (qscalePoint psi f a scalar base)).z ≠ 0,
        (Cryptopals.QuadraticTwistCount.shortCurve a b).Nonsingular
          ((fieldSpecialize x y (qscalePoint psi f a scalar base)).x /
            (fieldSpecialize x y (qscalePoint psi f a scalar base)).z ^ 2)
          ((fieldSpecialize x y (qscalePoint psi f a scalar base)).y /
            (fieldSpecialize x y (qscalePoint psi f a scalar base)).z ^ 3),
      Cryptopals.SchoofProjectiveGroup.decode a b
        (fieldSpecialize x y (qscalePoint psi f a scalar base)) onCurve =
          scalar • Cryptopals.SchoofProjectiveScale.decoded certifiedBase := by
  let result := Cryptopals.SchoofProjectiveScale.scale twoNonzero
    scalar certifiedBase
  have rawEq : fieldSpecialize x y (qscalePoint psi f a scalar base) =
      result.raw := fieldSpecialize_qscalePoint_eq_certified_raw
        psi f a b x y twoNonzero root curveEquation scalar base
        certifiedBase baseMeaning checked
  have outputOnCurve : ∀ _h : (fieldSpecialize x y
      (qscalePoint psi f a scalar base)).z ≠ 0,
      (Cryptopals.QuadraticTwistCount.shortCurve a b).Nonsingular
        ((fieldSpecialize x y (qscalePoint psi f a scalar base)).x /
          (fieldSpecialize x y (qscalePoint psi f a scalar base)).z ^ 2)
        ((fieldSpecialize x y (qscalePoint psi f a scalar base)).y /
          (fieldSpecialize x y (qscalePoint psi f a scalar base)).z ^ 3) := by
    rw [rawEq]
    exact result.onCurve
  refine ⟨outputOnCurve, ?_⟩
  simpa only [rawEq, Cryptopals.SchoofProjectiveScale.decoded] using
    (Cryptopals.SchoofProjectiveScale.decoded_scale
      twoNonzero scalar certifiedBase)

/-- The literal formal coordinate point `(X,Y,1)` used by the torsion-ring
    counter, before any division-polynomial reduction. -/
noncomputable def qaffineBase : RawPoint (K := K) :=
  ⟨constant X, ySymbol, one⟩

omit [DecidableEq K] in
theorem fieldSpecialize_qaffineBase (x y : K) :
    fieldSpecialize x y (qaffineBase (K := K)) = ⟨x, y, 1⟩ := by
  apply Point.ext <;>
    simp [fieldSpecialize, qaffineBase, evaluateAt, constant,
      ySymbol, one]

/-- For a certified affine torsion root, the actual formal-coordinate host
    scalar run agrees with Mathlib's certified elliptic-curve scalar loop. -/
theorem fieldSpecialize_qaffine_scalar_eq_certified_raw
    (psi : K[X]) (a b x y : K)
    [(Cryptopals.QuadraticTwistCount.shortCurve a b).IsElliptic]
    (twoNonzero : (2 : K) ≠ 0)
    (root : psi.eval x = 0)
    (curveEquation : y * y = (cubic a b).eval x)
    (onCurve : (Cryptopals.QuadraticTwistCount.shortCurve a b).Nonsingular x y)
    (scalar : Nat)
    (checked : RunCertificates psi (cubic a b) a scalar
      qinfinity qaffineBase) :
    fieldSpecialize x y
      (qscalePoint psi (cubic a b) a scalar qaffineBase) =
      (Cryptopals.SchoofProjectiveScale.scale twoNonzero scalar
        (Cryptopals.SchoofProjectiveScale.affineCertified
          a b x y onCurve)).raw := by
  exact fieldSpecialize_qscalePoint_eq_certified_raw
    psi (cubic a b) a b x y twoNonzero root curveEquation scalar
    qaffineBase
    (Cryptopals.SchoofProjectiveScale.affineCertified a b x y onCurve)
    (by simp [fieldSpecialize_qaffineBase,
      Cryptopals.SchoofProjectiveScale.affineCertified]) checked

/-- The source tests `z` first and does not test `y` when `z` is zero. -/
def VisitedDouble (psi f : K[X]) (point : RawPoint (K := K)) : Prop :=
  CheckedValue psi f point.z ∧
    (point.z ≠ zero → CheckedValue psi f point.y)

/-- The exact short-circuit zero tests of the source's branch-ordered adder.
    In particular, `left.y` is checked only when equal-coordinate inputs
    enter the doubling branch. -/
def VisitedAdd (psi f : K[X])
    (left right : RawPoint (K := K)) : Prop :=
  CheckedValue psi f left.z ∧
  (left.z ≠ zero → CheckedValue psi f right.z) ∧
  (left.z ≠ zero → right.z ≠ zero →
    CheckedValue psi f (qcrossX psi f left right)) ∧
  (left.z ≠ zero → right.z ≠ zero →
    qcrossX psi f left right = zero →
    CheckedValue psi f (qcrossY psi f left right)) ∧
  (left.z ≠ zero → right.z ≠ zero →
    qcrossX psi f left right = zero →
    qcrossY psi f left right = zero →
    CheckedValue psi f left.y)

/-- Branch-sensitive doubling requires certificates only for the zero tests
    that Python and C# actually execute. -/
theorem specialize_qdoubleHost_visited (psi f : K[X]) (a x : K)
    (root : psi.eval x = 0) (point : RawPoint (K := K))
    (visited : VisitedDouble psi f point) :
    specialize f x (qdoubleHost psi f a point) =
      doubleHost (quadraticAt f x (constant (C a)))
        (specialize f x point) := by
  classical
  have zStable := stableValue_of_zero_or_norm_bezout psi f x root
    point.z visited.1
  by_cases hz : point.z = zero
  · have target : (specialize f x point).z = 0 := by
      simpa [specialize] using zStable.mp hz
    simp [qdoubleHost, hz, doubleHost, target, specialize_qinfinity]
  · exact specialize_qdoubleHost psi f a x root point zStable
      (stableValue_of_zero_or_norm_bezout psi f x root
        point.y (visited.2 hz))

/-- The source's complete adder refines the quadratic-algebra adder under
    precisely the tests reached by its actual branch order. -/
theorem specialize_qaddHost_visited (psi f : K[X]) (a x : K)
    (root : psi.eval x = 0)
    (left right : RawPoint (K := K))
    (visited : VisitedAdd psi f left right) :
    specialize f x (qaddHost psi f a left right) =
      addHost (quadraticAt f x (constant (C a)))
        (specialize f x left) (specialize f x right) := by
  classical
  have leftZStable := stableValue_of_zero_or_norm_bezout psi f x root
    left.z visited.1
  have leftZ : left.z = zero ↔ (specialize f x left).z = 0 := by
    simpa [specialize, StableValue] using leftZStable
  by_cases lz : left.z = zero
  · have target := leftZ.mp lz
    simp [qaddHost, addHost, lz, target]
  · have targetL := mt leftZ.mpr lz
    have rightZStable := stableValue_of_zero_or_norm_bezout psi f x root
      right.z (visited.2.1 lz)
    have rightZ : right.z = zero ↔ (specialize f x right).z = 0 := by
      simpa [specialize, StableValue] using rightZStable
    by_cases rz : right.z = zero
    · have targetR := rightZ.mp rz
      simp [qaddHost, addHost, lz, rz, targetL, targetR]
    · have targetR := mt rightZ.mpr rz
      have crossXStable := stableValue_of_zero_or_norm_bezout
        psi f x root (qcrossX psi f left right) (visited.2.2.1 lz rz)
      have crossX : qcrossX psi f left right = zero ↔
          crossX (specialize f x left) (specialize f x right) = 0 := by
        rw [← quadraticAt_qcrossX psi f x root]
        exact crossXStable
      by_cases hx : qcrossX psi f left right = zero
      · have targetX := crossX.mp hx
        have crossYStable := stableValue_of_zero_or_norm_bezout
          psi f x root (qcrossY psi f left right)
            (visited.2.2.2.1 lz rz hx)
        have crossY : qcrossY psi f left right = zero ↔
            crossY (specialize f x left) (specialize f x right) = 0 := by
          rw [← quadraticAt_qcrossY psi f x root]
          exact crossYStable
        by_cases hy : qcrossY psi f left right = zero
        · have targetY := crossY.mp hy
          have doubled : VisitedDouble psi f left :=
            ⟨visited.1, fun _ => visited.2.2.2.2 lz rz hx hy⟩
          simp [qaddHost, addHost, lz, rz, hx, hy,
            targetL, targetR, targetX, targetY,
            specialize_qdoubleHost_visited psi f a x root left doubled]
        · have targetY := mt crossY.mpr hy
          simp [qaddHost, addHost, lz, rz, hx, hy,
            targetL, targetR, targetX, targetY,
            specialize_qinfinity]
      · have targetX := mt crossX.mpr hx
        simp [qaddHost, addHost, lz, rz, hx,
          targetL, targetR, targetX,
          specialize_qaddDistinct psi f x root]

omit [DecidableEq K] in
/-- The nonexceptional formulas commute with field specialization without
    any branch certificate. -/
theorem fieldSpecialize_qdouble (psi f : K[X]) (a x y : K)
    (root : psi.eval x = 0) (curveEquation : y * y = f.eval x)
    (point : RawPoint (K := K)) :
    fieldSpecialize x y (qdouble psi f a point) =
      double a (fieldSpecialize x y point) := by
  let hom := quadraticEvaluationHom (f.eval x) y curveEquation
  have quadratic := specialize_qdouble psi f a x root point
  rw [← map_specialize f x y curveEquation, quadratic,
    Cryptopals.SchoofSpecialization.map_double,
    map_quadratic_scalar f a x y curveEquation,
    map_specialize f x y curveEquation]

omit [DecidableEq K] in
theorem fieldSpecialize_qaddDistinct (psi f : K[X]) (x y : K)
    (root : psi.eval x = 0) (curveEquation : y * y = f.eval x)
    (left right : RawPoint (K := K)) :
    fieldSpecialize x y (qaddDistinct psi f left right) =
      addDistinct (fieldSpecialize x y left) (fieldSpecialize x y right) := by
  let hom := quadraticEvaluationHom (f.eval x) y curveEquation
  have quadratic := specialize_qaddDistinct psi f x root left right
  rw [← map_specialize f x y curveEquation, quadratic,
    Cryptopals.SchoofSpecialization.map_addDistinct,
    map_specialize f x y curveEquation,
    map_specialize f x y curveEquation]

/-- The branch-sensitive source doubling operation also agrees directly
    with the field Jacobian operation at either valid square-root sign. -/
theorem fieldSpecialize_qdoubleHost_visited (psi f : K[X]) (a x y : K)
    (root : psi.eval x = 0) (curveEquation : y * y = f.eval x)
    (point : RawPoint (K := K)) (visited : VisitedDouble psi f point) :
    fieldSpecialize x y (qdoubleHost psi f a point) =
      doubleHost a (fieldSpecialize x y point) := by
  classical
  have zStable : point.z = zero ↔
      (fieldSpecialize x y point).z = 0 := by
    simpa [fieldSpecialize] using
      (checkedValue_field_zero_iff psi f x y root curveEquation
        point.z visited.1).symm
  by_cases hz : point.z = zero
  · simp [qdoubleHost, hz, doubleHost, fieldSpecialize,
      qinfinity, infinity, evaluateAt, one, zero]
  · have targetZ := mt zStable.mpr hz
    have yStable : point.y = zero ↔
        (fieldSpecialize x y point).y = 0 := by
      simpa [fieldSpecialize] using
        (checkedValue_field_zero_iff psi f x y root curveEquation
          point.y (visited.2 hz)).symm
    by_cases hy : point.y = zero
    · simp [qdoubleHost, hy, doubleHost,
        fieldSpecialize, qinfinity, infinity, evaluateAt, one, zero]
    · have targetY := mt yStable.mpr hy
      simp [qdoubleHost, hz, hy, doubleHost, targetZ, targetY,
        fieldSpecialize_qdouble psi f a x y root curveEquation]

/-- The branch-sensitive source adder agrees with the field Jacobian adder
    without demanding inverse certificates for short-circuited values. -/
theorem fieldSpecialize_qaddHost_visited (psi f : K[X]) (a x y : K)
    (root : psi.eval x = 0) (curveEquation : y * y = f.eval x)
    (left right : RawPoint (K := K))
    (visited : VisitedAdd psi f left right) :
    fieldSpecialize x y (qaddHost psi f a left right) =
      addHost a (fieldSpecialize x y left) (fieldSpecialize x y right) := by
  classical
  have leftZ : left.z = zero ↔
      (fieldSpecialize x y left).z = 0 := by
    simpa [fieldSpecialize] using
      (checkedValue_field_zero_iff psi f x y root curveEquation
        left.z visited.1).symm
  by_cases lz : left.z = zero
  · have target := leftZ.mp lz
    simp [qaddHost, addHost, lz, target]
  · have targetL := mt leftZ.mpr lz
    have rightZ : right.z = zero ↔
        (fieldSpecialize x y right).z = 0 := by
      simpa [fieldSpecialize] using
        (checkedValue_field_zero_iff psi f x y root curveEquation
          right.z (visited.2.1 lz)).symm
    by_cases rz : right.z = zero
    · have targetR := rightZ.mp rz
      simp [qaddHost, addHost, lz, rz, targetL, targetR]
    · have targetR := mt rightZ.mpr rz
      have crossXStable : qcrossX psi f left right = zero ↔
          crossX (fieldSpecialize x y left)
            (fieldSpecialize x y right) = 0 := by
        rw [← fieldSpecialize_qcrossX psi f x y root curveEquation]
        exact (checkedValue_field_zero_iff psi f x y root curveEquation
          _ (visited.2.2.1 lz rz)).symm
      by_cases hx : qcrossX psi f left right = zero
      · have targetX := crossXStable.mp hx
        have crossYStable : qcrossY psi f left right = zero ↔
            crossY (fieldSpecialize x y left)
              (fieldSpecialize x y right) = 0 := by
          rw [← fieldSpecialize_qcrossY psi f x y root curveEquation]
          exact (checkedValue_field_zero_iff psi f x y root curveEquation
            _ (visited.2.2.2.1 lz rz hx)).symm
        by_cases hy : qcrossY psi f left right = zero
        · have targetY := crossYStable.mp hy
          have doubled : VisitedDouble psi f left :=
            ⟨visited.1, fun _ => visited.2.2.2.2 lz rz hx hy⟩
          simp [qaddHost, addHost, lz, rz, hx, hy,
            targetL, targetR, targetX, targetY,
            fieldSpecialize_qdoubleHost_visited psi f a x y root
              curveEquation left doubled]
        · have targetY := mt crossYStable.mpr hy
          simp [qaddHost, addHost, lz, rz, hx, hy,
            targetL, targetR, targetX, targetY,
            fieldSpecialize_qinfinity]
      · have targetX := mt crossXStable.mpr hx
        simp [qaddHost, addHost, lz, rz, hx,
          targetL, targetR, targetX,
          fieldSpecialize_qaddDistinct psi f x y root curveEquation]

/-- Exactly the zero tests reached by the source's bitwise scalar run,
    respecting both the bit branch and each host operation's short circuits. -/
noncomputable def VisitedRun (psi f : K[X]) (a : K)
    (scalar : Nat) (acc base : RawPoint (K := K)) : Prop :=
  if zero : scalar = 0 then True
  else
    (if scalar % 2 = 1 then VisitedAdd psi f acc base else True) ∧
    VisitedDouble psi f base ∧
    VisitedRun psi f a (scalar / 2)
      (if scalar % 2 = 1 then qaddHost psi f a acc base else acc)
      (qdoubleHost psi f a base)
termination_by scalar
decreasing_by omega

/-- The exact visited-test transcript suffices to refine the complete host
    scalar loop at every compatible field point. -/
theorem fieldSpecialize_qscaleLoop_visited (psi f : K[X]) (a x y : K)
    (root : psi.eval x = 0) (curveEquation : y * y = f.eval x)
    (scalar : Nat) (acc base : RawPoint (K := K))
    (visited : VisitedRun psi f a scalar acc base) :
    fieldSpecialize x y (qscaleLoop psi f a scalar acc base) =
      fieldScaleLoop a scalar
        (fieldSpecialize x y acc) (fieldSpecialize x y base) := by
  induction scalar using Nat.strong_induction_on generalizing acc base with
  | h scalar ih =>
      classical
      by_cases empty : scalar = 0
      · subst scalar
        simp [qscaleLoop, fieldScaleLoop]
      · have smaller : scalar / 2 < scalar := by omega
        have steps :
            (if scalar % 2 = 1 then VisitedAdd psi f acc base else True) ∧
            VisitedDouble psi f base ∧
            VisitedRun psi f a (scalar / 2)
              (if scalar % 2 = 1 then qaddHost psi f a acc base else acc)
              (qdoubleHost psi f a base) := by
          rw [VisitedRun, dite_eq_right empty] at visited
          exact visited
        have nextBase :
            fieldSpecialize x y (qdoubleHost psi f a base) =
              doubleHost a (fieldSpecialize x y base) :=
          fieldSpecialize_qdoubleHost_visited psi f a x y root
            curveEquation base steps.2.1
        have nextAcc :
            fieldSpecialize x y
              (if scalar % 2 = 1 then qaddHost psi f a acc base else acc) =
              (if scalar % 2 = 1 then
                addHost a (fieldSpecialize x y acc) (fieldSpecialize x y base)
                else fieldSpecialize x y acc) := by
          by_cases bit : scalar % 2 = 1
          · have tests : VisitedAdd psi f acc base := by
              simpa only [bit, ite_true] using steps.1
            simp only [bit, ite_true]
            exact fieldSpecialize_qaddHost_visited psi f a x y root
              curveEquation acc base tests
          · simp [bit]
        rw [qscaleLoop, dite_eq_right empty,
          fieldScaleLoop, dite_eq_right empty]
        rw [ih (scalar / 2) smaller _ _ steps.2.2,
          nextAcc, nextBase]

/-- In particular the source's infinity-initialized scalar result agrees
    with the field loop under the exact visited-test transcript. -/
theorem fieldSpecialize_qscalePoint_visited (psi f : K[X]) (a x y : K)
    (root : psi.eval x = 0) (curveEquation : y * y = f.eval x)
    (scalar : Nat) (base : RawPoint (K := K))
    (visited : VisitedRun psi f a scalar qinfinity base) :
    fieldSpecialize x y (qscalePoint psi f a scalar base) =
      fieldScaleLoop a scalar (infinity : Point K)
        (fieldSpecialize x y base) := by
  rw [qscalePoint,
    fieldSpecialize_qscaleLoop_visited psi f a x y root curveEquation
      scalar qinfinity base visited,
    fieldSpecialize_qinfinity]

/-- The branch-sensitive scalar proof reaches the same certified Mathlib
    group loop as the stronger all-branches transcript. -/
theorem fieldSpecialize_qscalePoint_visited_eq_certified_raw
    (psi f : K[X]) (a b x y : K)
    [(Cryptopals.QuadraticTwistCount.shortCurve a b).IsElliptic]
    (twoNonzero : (2 : K) ≠ 0)
    (root : psi.eval x = 0) (curveEquation : y * y = f.eval x)
    (scalar : Nat) (base : RawPoint (K := K))
    (certifiedBase : Cryptopals.SchoofProjectiveScale.Certified a b)
    (baseMeaning : fieldSpecialize x y base = certifiedBase.raw)
    (visited : VisitedRun psi f a scalar qinfinity base) :
    fieldSpecialize x y (qscalePoint psi f a scalar base) =
      (Cryptopals.SchoofProjectiveScale.scale twoNonzero
        scalar certifiedBase).raw := by
  rw [fieldSpecialize_qscalePoint_visited psi f a x y root curveEquation
    scalar base visited, baseMeaning]
  simpa [Cryptopals.SchoofProjectiveScale.scale,
    Cryptopals.SchoofProjectiveScale.zero] using
    fieldScaleLoop_eq_certified_raw a b twoNonzero scalar
      (Cryptopals.SchoofProjectiveScale.zero a b) certifiedBase

/-- The literal formal base `(X,Y,1)` now needs only tests actually executed
    by the source to refine a certified affine torsion point. -/
theorem fieldSpecialize_qaffine_scalar_visited_eq_certified_raw
    (psi : K[X]) (a b x y : K)
    [(Cryptopals.QuadraticTwistCount.shortCurve a b).IsElliptic]
    (twoNonzero : (2 : K) ≠ 0)
    (root : psi.eval x = 0)
    (curveEquation : y * y = (cubic a b).eval x)
    (onCurve : (Cryptopals.QuadraticTwistCount.shortCurve a b).Nonsingular x y)
    (scalar : Nat)
    (visited : VisitedRun psi (cubic a b) a scalar
      qinfinity qaffineBase) :
    fieldSpecialize x y
      (qscalePoint psi (cubic a b) a scalar qaffineBase) =
      (Cryptopals.SchoofProjectiveScale.scale twoNonzero scalar
        (Cryptopals.SchoofProjectiveScale.affineCertified
          a b x y onCurve)).raw := by
  exact fieldSpecialize_qscalePoint_visited_eq_certified_raw
    psi (cubic a b) a b x y twoNonzero root curveEquation scalar
    qaffineBase
    (Cryptopals.SchoofProjectiveScale.affineCertified a b x y onCurve)
    (by simp [fieldSpecialize_qaffineBase,
      Cryptopals.SchoofProjectiveScale.affineCertified]) visited

/-- Both infinity flags are tested, but the host checks the y cross
    difference only after the x cross difference is zero. -/
def VisitedSame (psi f : K[X])
    (left right : RawPoint (K := K)) : Prop :=
  CheckedValue psi f left.z ∧ CheckedValue psi f right.z ∧
  (left.z ≠ zero → right.z ≠ zero →
    CheckedValue psi f (qcrossX psi f left right)) ∧
  (left.z ≠ zero → right.z ≠ zero →
    qcrossX psi f left right = zero →
    CheckedValue psi f (qcrossY psi f left right))

/-- The actual short-circuit comparison of both Schoof hosts has the exact
    field Jacobian equality truth value at a certified component root. -/
theorem qsamePoint_iff_fieldSpecialize_visited (psi f : K[X]) (x y : K)
    (root : psi.eval x = 0) (curveEquation : y * y = f.eval x)
    (left right : RawPoint (K := K))
    (visited : VisitedSame psi f left right) :
    qsamePoint psi f left right ↔
      samePoint (fieldSpecialize x y left) (fieldSpecialize x y right) := by
  classical
  have leftZ : left.z = zero ↔
      (fieldSpecialize x y left).z = 0 := by
    simpa [fieldSpecialize] using
      (checkedValue_field_zero_iff psi f x y root curveEquation
        left.z visited.1).symm
  have rightZ : right.z = zero ↔
      (fieldSpecialize x y right).z = 0 := by
    simpa [fieldSpecialize] using
      (checkedValue_field_zero_iff psi f x y root curveEquation
        right.z visited.2.1).symm
  have branchStable : (left.z = zero ∨ right.z = zero) ↔
      ((fieldSpecialize x y left).z = 0 ∨
        (fieldSpecialize x y right).z = 0) :=
    or_congr leftZ rightZ
  by_cases branch : left.z = zero ∨ right.z = zero
  · have target := branchStable.mp branch
    simp [qsamePoint, samePoint, target, leftZ, rightZ]
  · have lz : left.z ≠ zero := fun hz => branch (Or.inl hz)
    have rz : right.z ≠ zero := fun hz => branch (Or.inr hz)
    have target := mt branchStable.mpr branch
    have targetReversed : ¬(0 = (fieldSpecialize x y left).z ∨
        0 = (fieldSpecialize x y right).z) := by
      simpa [eq_comm] using target
    have crossXStable : qcrossX psi f left right = zero ↔
        crossX (fieldSpecialize x y left)
          (fieldSpecialize x y right) = 0 := by
      rw [← fieldSpecialize_qcrossX psi f x y root curveEquation]
      exact (checkedValue_field_zero_iff psi f x y root curveEquation
        _ (visited.2.2.1 lz rz)).symm
    by_cases hx : qcrossX psi f left right = zero
    · have targetX := crossXStable.mp hx
      have crossYStable : qcrossY psi f left right = zero ↔
          crossY (fieldSpecialize x y left)
            (fieldSpecialize x y right) = 0 := by
        rw [← fieldSpecialize_qcrossY psi f x y root curveEquation]
        exact (checkedValue_field_zero_iff psi f x y root curveEquation
          _ (visited.2.2.2 lz rz hx)).symm
      simp [qsamePoint, samePoint, branch, targetReversed, hx,
        crossYStable, crossY,
        Cryptopals.SchoofProjective.crossY, eq_comm]
      constructor
      · intro hy
        exact ⟨sub_eq_zero.mp targetX, sub_eq_zero.mp hy.symm⟩
      · rintro ⟨_, hy⟩
        exact (sub_eq_zero.mpr hy).symm
    · have targetX := mt crossXStable.mpr hx
      simp [qsamePoint, samePoint, branch, targetReversed, hx,
        eq_comm]
      intro xEqual
      exact False.elim (targetX (sub_eq_zero.mpr xEqual))

/-- With certified point operands, the exact source comparison transcript
    decides equality in Mathlib's elliptic-curve group. -/
theorem qsamePoint_iff_decoded_visited (psi f : K[X]) (a b x y : K)
    (root : psi.eval x = 0) (curveEquation : y * y = f.eval x)
    (left right : RawPoint (K := K))
    (certifiedLeft certifiedRight :
      Cryptopals.SchoofProjectiveScale.Certified a b)
    (leftMeaning : fieldSpecialize x y left = certifiedLeft.raw)
    (rightMeaning : fieldSpecialize x y right = certifiedRight.raw)
    (visited : VisitedSame psi f left right) :
    qsamePoint psi f left right ↔
      Cryptopals.SchoofProjectiveScale.decoded certifiedLeft =
        Cryptopals.SchoofProjectiveScale.decoded certifiedRight := by
  rw [qsamePoint_iff_fieldSpecialize_visited psi f x y root curveEquation
    left right visited, leftMeaning, rightMeaning]
  exact Cryptopals.SchoofProjectiveGroup.samePoint_iff_decode_eq
    a b certifiedLeft.raw certifiedRight.raw
    certifiedLeft.onCurve certifiedRight.onCurve

/-- The equality checker subtracts in the reverse order from the adder's
    `h`, exactly as in Python and C#. The tested pair itself matters when a
    failed inverse is passed to the split controller. -/
noncomputable def qsameCrossX (psi f : K[X])
    (left right : RawPoint (K := K)) : Pair K[X] :=
  qsub psi
    (qmul psi f left.x (qmul psi f right.z right.z))
    (qmul psi f right.x (qmul psi f left.z left.z))

noncomputable def qsameCrossY (psi f : K[X])
    (left right : RawPoint (K := K)) : Pair K[X] :=
  let leftZ2 := qmul psi f left.z left.z
  let rightZ2 := qmul psi f right.z right.z
  qsub psi
    (qmul psi f left.y (qmul psi f right.z rightZ2))
    (qmul psi f right.y (qmul psi f left.z leftZ2))

omit [DecidableEq K] in
/-- The literal comparison cross differences are negatives of the adder's
    cross differences at every torsion root. -/
theorem quadraticAt_qsameCrossX (psi f : K[X]) (x : K)
    (root : psi.eval x = 0)
    (left right : RawPoint (K := K)) :
    quadraticAt f x (qsameCrossX psi f left right) =
      -crossX (specialize f x left) (specialize f x right) := by
  simp [qsameCrossX, crossX, specialize,
    quadraticAt_qsub psi f x root,
    quadraticAt_qmul psi f x root]
  ring

omit [DecidableEq K] in
theorem quadraticAt_qsameCrossY (psi f : K[X]) (x : K)
    (root : psi.eval x = 0)
    (left right : RawPoint (K := K)) :
    quadraticAt f x (qsameCrossY psi f left right) =
      -crossY (specialize f x left) (specialize f x right) := by
  simp [qsameCrossY, crossY, specialize,
    quadraticAt_qsub psi f x root,
    quadraticAt_qmul psi f x root]
  ring

omit [DecidableEq K] in
theorem fieldSpecialize_qsameCrossX (psi f : K[X]) (x y : K)
    (root : psi.eval x = 0) (curveEquation : y * y = f.eval x)
    (left right : RawPoint (K := K)) :
    evaluateAt x y (qsameCrossX psi f left right) =
      -crossX (fieldSpecialize x y left)
        (fieldSpecialize x y right) := by
  rw [← evaluateAt_via_quadratic f x y curveEquation]
  change quadraticEvaluationHom (f.eval x) y curveEquation
    (quadraticAt f x (qsameCrossX psi f left right)) = _
  rw [quadraticAt_qsameCrossX psi f x root, map_neg,
    Cryptopals.SchoofSpecialization.map_crossX,
    map_specialize f x y curveEquation,
    map_specialize f x y curveEquation]

omit [DecidableEq K] in
theorem fieldSpecialize_qsameCrossY (psi f : K[X]) (x y : K)
    (root : psi.eval x = 0) (curveEquation : y * y = f.eval x)
    (left right : RawPoint (K := K)) :
    evaluateAt x y (qsameCrossY psi f left right) =
      -crossY (fieldSpecialize x y left)
        (fieldSpecialize x y right) := by
  rw [← evaluateAt_via_quadratic f x y curveEquation]
  change quadraticEvaluationHom (f.eval x) y curveEquation
    (quadraticAt f x (qsameCrossY psi f left right)) = _
  rw [quadraticAt_qsameCrossY psi f x root, map_neg,
    Cryptopals.SchoofSpecialization.map_crossY,
    map_specialize f x y curveEquation,
    map_specialize f x y curveEquation]

/-- The actual source comparison, including its reversed cross differences. -/
noncomputable def qsamePointSource (psi f : K[X])
    (left right : RawPoint (K := K)) : Prop := by
  classical
  exact if left.z = zero ∨ right.z = zero then
      left.z = zero ∧ right.z = zero
    else qsameCrossX psi f left right = zero ∧
      qsameCrossY psi f left right = zero

def VisitedSameSource (psi f : K[X])
    (left right : RawPoint (K := K)) : Prop :=
  CheckedValue psi f left.z ∧ CheckedValue psi f right.z ∧
  (left.z ≠ zero → right.z ≠ zero →
    CheckedValue psi f (qsameCrossX psi f left right)) ∧
  (left.z ≠ zero → right.z ≠ zero →
    qsameCrossX psi f left right = zero →
    CheckedValue psi f (qsameCrossY psi f left right))

/-- Certificates for the literal reversed differences suffice for the
    field equality test, with no extra inversions on skipped branches. -/
theorem qsamePointSource_iff_fieldSpecialize (psi f : K[X]) (x y : K)
    (root : psi.eval x = 0) (curveEquation : y * y = f.eval x)
    (left right : RawPoint (K := K))
    (visited : VisitedSameSource psi f left right) :
    qsamePointSource psi f left right ↔
      samePoint (fieldSpecialize x y left) (fieldSpecialize x y right) := by
  classical
  have leftZ : left.z = zero ↔
      (fieldSpecialize x y left).z = 0 := by
    simpa [fieldSpecialize] using
      (checkedValue_field_zero_iff psi f x y root curveEquation
        left.z visited.1).symm
  have rightZ : right.z = zero ↔
      (fieldSpecialize x y right).z = 0 := by
    simpa [fieldSpecialize] using
      (checkedValue_field_zero_iff psi f x y root curveEquation
        right.z visited.2.1).symm
  have branchStable : (left.z = zero ∨ right.z = zero) ↔
      ((fieldSpecialize x y left).z = 0 ∨
        (fieldSpecialize x y right).z = 0) :=
    or_congr leftZ rightZ
  by_cases branch : left.z = zero ∨ right.z = zero
  · have target := branchStable.mp branch
    simp [qsamePointSource, samePoint, target, leftZ, rightZ]
  · have lz : left.z ≠ zero := fun hz => branch (Or.inl hz)
    have rz : right.z ≠ zero := fun hz => branch (Or.inr hz)
    have target := mt branchStable.mpr branch
    have targetReversed : ¬(0 = (fieldSpecialize x y left).z ∨
        0 = (fieldSpecialize x y right).z) := by
      simpa [eq_comm] using target
    have crossXStable : qsameCrossX psi f left right = zero ↔
        crossX (fieldSpecialize x y left)
          (fieldSpecialize x y right) = 0 := by
      have checkedZero :=
        (checkedValue_field_zero_iff psi f x y root curveEquation
          _ (visited.2.2.1 lz rz)).symm
      rw [fieldSpecialize_qsameCrossX psi f x y root curveEquation]
        at checkedZero
      simpa only [neg_eq_zero] using checkedZero
    by_cases hx : qsameCrossX psi f left right = zero
    · have targetX := crossXStable.mp hx
      have crossYStable : qsameCrossY psi f left right = zero ↔
          crossY (fieldSpecialize x y left)
            (fieldSpecialize x y right) = 0 := by
        have checkedZero :=
          (checkedValue_field_zero_iff psi f x y root curveEquation
            _ (visited.2.2.2 lz rz hx)).symm
        rw [fieldSpecialize_qsameCrossY psi f x y root curveEquation]
          at checkedZero
        simpa only [neg_eq_zero] using checkedZero
      simp [qsamePointSource, samePoint, branch, targetReversed, hx,
        crossYStable, crossY,
        Cryptopals.SchoofProjective.crossY, eq_comm]
      constructor
      · intro hy
        exact ⟨sub_eq_zero.mp targetX, sub_eq_zero.mp hy.symm⟩
      · rintro ⟨_, hy⟩
        exact (sub_eq_zero.mpr hy).symm
    · have targetX := mt crossXStable.mpr hx
      simp [qsamePointSource, samePoint, branch, targetReversed, hx,
        eq_comm]
      intro xEqual
      exact False.elim (targetX (sub_eq_zero.mpr xEqual))

/-- The exact odd-prime target assembled by both source counters. -/
noncomputable def qtraceTarget (psi f : K[X]) (a : K)
    (characteristic ell : Nat) (point twice : RawPoint (K := K)) :
    RawPoint (K := K) :=
  qaddHost psi f a twice
    (qscalePoint psi f a (characteristic % ell) point)

/-- The source's complete candidate range and branch-ordered equality test. -/
noncomputable def qtraceScan (psi f : K[X]) (a : K)
    (ell characteristic : Nat)
    (point frobenius twice : RawPoint (K := K)) : List Nat := by
  classical
  exact Cryptopals.SchoofTraceCRT.matchingTraces ell
    (fun candidate => decide (qsamePointSource psi f
      (qtraceTarget psi f a characteristic ell point twice)
      (qscalePoint psi f a candidate frobenius)))

/-- One completed source-shaped component scan has the unique mathematical
    Frobenius trace residue. The only runtime premises are exactly the
    visited zero/inverse certificates for its scalar, add, and comparison
    operations; the group premises state the torsion and trace mathematics. -/
theorem qtraceScan_singleton_of_visited (psi f : K[X]) (a b x y : K)
    [(Cryptopals.QuadraticTwistCount.shortCurve a b).IsElliptic]
    (twoNonzero : (2 : K) ≠ 0)
    (root : psi.eval x = 0) (curveEquation : y * y = f.eval x)
    (ell characteristic actual : Nat)
    (point frobenius twice : RawPoint (K := K))
    (certifiedPoint certifiedFrobenius certifiedTwice :
      Cryptopals.SchoofProjectiveScale.Certified a b)
    (pointMeaning : fieldSpecialize x y point = certifiedPoint.raw)
    (frobeniusMeaning : fieldSpecialize x y frobenius =
      certifiedFrobenius.raw)
    (twiceMeaning : fieldSpecialize x y twice = certifiedTwice.raw)
    (pointOrder : addOrderOf
      (Cryptopals.SchoofProjectiveScale.decoded certifiedPoint) = ell)
    (imageOrder : addOrderOf
      (Cryptopals.SchoofProjectiveScale.decoded certifiedFrobenius) = ell)
    (actualBound : actual < ell)
    (traceEquation :
      Cryptopals.SchoofProjectiveScale.decoded certifiedTwice +
        characteristic • Cryptopals.SchoofProjectiveScale.decoded
          certifiedPoint =
        actual • Cryptopals.SchoofProjectiveScale.decoded
          certifiedFrobenius)
    (visitedPoint : VisitedRun psi f a (characteristic % ell)
      qinfinity point)
    (visitedTarget : VisitedAdd psi f twice
      (qscalePoint psi f a (characteristic % ell) point))
    (visitedCandidates : ∀ candidate < ell,
      VisitedRun psi f a candidate qinfinity frobenius)
    (visitedComparisons : ∀ candidate < ell,
      VisitedSameSource psi f
        (qtraceTarget psi f a characteristic ell point twice)
        (qscalePoint psi f a candidate frobenius)) :
    qtraceScan psi f a ell characteristic point frobenius twice =
      [actual] := by
  classical
  let certifiedTarget := Cryptopals.SchoofProjectiveScale.add twoNonzero
    certifiedTwice
    (Cryptopals.SchoofProjectiveScale.scale twoNonzero
      (characteristic % ell) certifiedPoint)
  have pointScaledMeaning :=
    fieldSpecialize_qscalePoint_visited_eq_certified_raw
      psi f a b x y twoNonzero root curveEquation
      (characteristic % ell) point certifiedPoint pointMeaning visitedPoint
  have targetMeaning : fieldSpecialize x y
      (qtraceTarget psi f a characteristic ell point twice) =
      certifiedTarget.raw := by
    unfold qtraceTarget certifiedTarget
    rw [fieldSpecialize_qaddHost_visited psi f a x y root curveEquation
      twice _ visitedTarget, twiceMeaning, pointScaledMeaning]
    rfl
  have candidateMeaning (candidate : Nat) (bound : candidate < ell) :
      fieldSpecialize x y (qscalePoint psi f a candidate frobenius) =
        (Cryptopals.SchoofProjectiveScale.scale twoNonzero candidate
          certifiedFrobenius).raw :=
    fieldSpecialize_qscalePoint_visited_eq_certified_raw
      psi f a b x y twoNonzero root curveEquation candidate
      frobenius certifiedFrobenius frobeniusMeaning
      (visitedCandidates candidate bound)
  have sameScan : qtraceScan psi f a ell characteristic point
      frobenius twice =
      Cryptopals.SchoofTraceCRT.matchingTraces ell
        (fun candidate => decide (samePoint certifiedTarget.raw
          (Cryptopals.SchoofProjectiveScale.scale twoNonzero
            candidate certifiedFrobenius).raw)) := by
    unfold qtraceScan Cryptopals.SchoofTraceCRT.matchingTraces
    apply List.filter_congr
    intro candidate member
    have bound := List.mem_range.mp member
    apply Bool.decide_congr
    rw [qsamePointSource_iff_fieldSpecialize psi f x y root
      curveEquation _ _ (visitedComparisons candidate bound),
      targetMeaning, candidateMeaning candidate bound]
  rw [sameScan]
  exact Cryptopals.SchoofProjectiveScale.certified_trace_scan_singleton
    twoNonzero ell characteristic actual certifiedPoint certifiedFrobenius
    certifiedTwice pointOrder imageOrder actualBound traceEquation

end Cryptopals.SchoofPairProjective
