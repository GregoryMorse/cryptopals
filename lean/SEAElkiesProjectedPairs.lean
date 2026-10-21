import SEAElkiesReachedTrajectory

set_option autoImplicit false

/-! A linear signed component has already substituted its polynomial y root.
Every pair passed to the source zero test must therefore have an empty
times-y array, including intermediate Jacobian coordinates. -/
namespace Cryptopals.SEAElkiesProjectedPairs

open Polynomial SchoofTorsionRing SchoofPairProjective
open SEAElkiesLinearBaseChange SEAElkiesIncrementalBaseChange
open SEAElkiesLeafTranscript SchoofSplitTermination

def ProjectedPair {F : Type*} [Field F]
    (value : Pair F[X]) : Prop := value.timesY = 0

def ProjectedPoint {F : Type*} [Field F]
    (point : RawPoint (K := F)) : Prop :=
  ProjectedPair point.x ∧ ProjectedPair point.y ∧ ProjectedPair point.z

theorem projected_zero {F : Type*} [Field F] :
    ProjectedPair (SchoofTorsionRing.zero : Pair F[X]) := rfl

theorem projected_one {F : Type*} [Field F] :
    ProjectedPair (SchoofTorsionRing.one : Pair F[X]) := rfl

theorem projected_constant {F : Type*} [Field F] (value : F[X]) :
    ProjectedPair (constant value) := rfl

theorem projected_qadd {F : Type*} [Field F] [DecidableEq F]
    (psi : F[X]) (left right : Pair F[X])
    (leftProjected : ProjectedPair left)
    (rightProjected : ProjectedPair right) :
    ProjectedPair (qadd psi left right) := by
  change left.timesY = 0 at leftProjected
  change right.timesY = 0 at rightProjected
  simp [ProjectedPair, qadd, reducePair, reduce, add,
    leftProjected, rightProjected]

theorem projected_qneg {F : Type*} [Field F] [DecidableEq F]
    (value : Pair F[X]) (projected : ProjectedPair value) :
    ProjectedPair (qneg value) := by
  change value.timesY = 0 at projected
  simp [ProjectedPair, qneg, neg, projected]

theorem projected_qsub {F : Type*} [Field F] [DecidableEq F]
    (psi : F[X]) (left right : Pair F[X])
    (leftProjected : ProjectedPair left)
    (rightProjected : ProjectedPair right) :
    ProjectedPair (qsub psi left right) := by
  exact projected_qadd psi left (qneg right) leftProjected
    (projected_qneg right rightProjected)

theorem projected_qmul {F : Type*} [Field F] [DecidableEq F]
    (psi f : F[X]) (left right : Pair F[X])
    (leftProjected : ProjectedPair left)
    (rightProjected : ProjectedPair right) :
    ProjectedPair (qmul psi f left right) := by
  change left.timesY = 0 at leftProjected
  change right.timesY = 0 at rightProjected
  simp [ProjectedPair, qmul, quotientMul, reducePair, reduce, mul,
    leftProjected, rightProjected]

theorem projected_qscale {F : Type*} [Field F] [DecidableEq F]
    (psi f : F[X]) (scalar : Nat) (value : Pair F[X])
    (projected : ProjectedPair value) :
    ProjectedPair (qscale psi f scalar value) := by
  exact projected_qmul psi f _ value
    (projected_constant _) projected

theorem projected_qinfinity {F : Type*} [Field F] [DecidableEq F] :
    ProjectedPoint (qinfinity (K := F)) := by
  exact ⟨projected_zero, projected_one, projected_zero⟩

theorem projected_qlinearBase {F : Type*} [Field F]
    [DecidableEq F] (root : F[X]) :
    ProjectedPoint (qlinearBase root) := by
  exact ⟨projected_constant _, projected_constant _, projected_one⟩

theorem projected_qdouble {F : Type*} [Field F] [DecidableEq F]
    (psi f : F[X]) (a : F) (point : RawPoint (K := F))
    (projected : ProjectedPoint point) :
    ProjectedPoint (qdouble psi f a point) := by
  obtain ⟨hx, hy, hz⟩ := projected
  let xx := qmul psi f point.x point.x
  let yy := qmul psi f point.y point.y
  let yyyy := qmul psi f yy yy
  let s := qscale psi f 4 (qmul psi f point.x yy)
  let z2 := qmul psi f point.z point.z
  let m := qadd psi (qscale psi f 3 xx)
    (qmul psi f (constant (C a)) (qmul psi f z2 z2))
  let x3 := qsub psi (qmul psi f m m) (qscale psi f 2 s)
  have hxx : ProjectedPair xx := projected_qmul psi f _ _ hx hx
  have hyy : ProjectedPair yy := projected_qmul psi f _ _ hy hy
  have hyyyy : ProjectedPair yyyy := projected_qmul psi f _ _ hyy hyy
  have hs : ProjectedPair s := projected_qscale psi f 4 _
    (projected_qmul psi f _ _ hx hyy)
  have hz2 : ProjectedPair z2 := projected_qmul psi f _ _ hz hz
  have hm : ProjectedPair m := projected_qadd psi _ _
    (projected_qscale psi f 3 _ hxx)
    (projected_qmul psi f _ _ (projected_constant _)
      (projected_qmul psi f _ _ hz2 hz2))
  have hx3 : ProjectedPair x3 := projected_qsub psi _ _
    (projected_qmul psi f _ _ hm hm)
    (projected_qscale psi f 2 _ hs)
  have hy3 : ProjectedPair
      (qsub psi (qmul psi f m (qsub psi s x3))
        (qscale psi f 8 yyyy)) := projected_qsub psi _ _
    (projected_qmul psi f _ _ hm (projected_qsub psi _ _ hs hx3))
    (projected_qscale psi f 8 _ hyyyy)
  have hz3 : ProjectedPair
      (qscale psi f 2 (qmul psi f point.y point.z)) :=
    projected_qscale psi f 2 _ (projected_qmul psi f _ _ hy hz)
  change ProjectedPoint
    ⟨x3, qsub psi (qmul psi f m (qsub psi s x3))
      (qscale psi f 8 yyyy),
      qscale psi f 2 (qmul psi f point.y point.z)⟩
  exact ⟨hx3, hy3, hz3⟩

theorem projected_qdoubleHost {F : Type*} [Field F] [DecidableEq F]
    (psi f : F[X]) (a : F) (point : RawPoint (K := F))
    (projected : ProjectedPoint point) :
    ProjectedPoint (qdoubleHost psi f a point) := by
  classical
  by_cases exceptional : point.z = SchoofTorsionRing.zero ∨
      point.y = SchoofTorsionRing.zero
  · simpa [qdoubleHost, exceptional] using
      (projected_qinfinity (F := F))
  · simpa [qdoubleHost, exceptional] using
      projected_qdouble psi f a point projected

theorem projected_qcrossX {F : Type*} [Field F] [DecidableEq F]
    (psi f : F[X]) (left right : RawPoint (K := F))
    (leftProjected : ProjectedPoint left)
    (rightProjected : ProjectedPoint right) :
    ProjectedPair (qcrossX psi f left right) := by
  obtain ⟨lx, _, lz⟩ := leftProjected
  obtain ⟨rx, _, rz⟩ := rightProjected
  exact projected_qsub psi _ _
    (projected_qmul psi f _ _ rx (projected_qmul psi f _ _ lz lz))
    (projected_qmul psi f _ _ lx (projected_qmul psi f _ _ rz rz))

theorem projected_qcrossY {F : Type*} [Field F] [DecidableEq F]
    (psi f : F[X]) (left right : RawPoint (K := F))
    (leftProjected : ProjectedPoint left)
    (rightProjected : ProjectedPoint right) :
    ProjectedPair (qcrossY psi f left right) := by
  obtain ⟨_, ly, lz⟩ := leftProjected
  obtain ⟨_, ry, rz⟩ := rightProjected
  let leftZ2 := qmul psi f left.z left.z
  let rightZ2 := qmul psi f right.z right.z
  have hlz2 : ProjectedPair leftZ2 := projected_qmul psi f _ _ lz lz
  have hrz2 : ProjectedPair rightZ2 := projected_qmul psi f _ _ rz rz
  change ProjectedPair
    (qsub psi (qmul psi f right.y (qmul psi f left.z leftZ2))
      (qmul psi f left.y (qmul psi f right.z rightZ2)))
  exact projected_qsub psi _ _
    (projected_qmul psi f _ _ ry
      (projected_qmul psi f _ _ lz hlz2))
    (projected_qmul psi f _ _ ly
      (projected_qmul psi f _ _ rz hrz2))

theorem projected_qaddDistinct {F : Type*} [Field F] [DecidableEq F]
    (psi f : F[X]) (left right : RawPoint (K := F))
    (leftProjected : ProjectedPoint left)
    (rightProjected : ProjectedPoint right) :
    ProjectedPoint (qaddDistinct psi f left right) := by
  obtain ⟨lx, ly, lz⟩ := leftProjected
  obtain ⟨rx, ry, rz⟩ := rightProjected
  let h := qcrossX psi f left right
  let r := qcrossY psi f left right
  let h2 := qmul psi f h h
  let h3 := qmul psi f h h2
  let rightZ2 := qmul psi f right.z right.z
  let u1h2 := qmul psi f (qmul psi f left.x rightZ2) h2
  let x3 := qsub psi (qsub psi (qmul psi f r r) h3)
    (qscale psi f 2 u1h2)
  have hh : ProjectedPair h := projected_qcrossX psi f left right
    ⟨lx, ly, lz⟩ ⟨rx, ry, rz⟩
  have hr : ProjectedPair r := projected_qcrossY psi f left right
    ⟨lx, ly, lz⟩ ⟨rx, ry, rz⟩
  have hh2 : ProjectedPair h2 := projected_qmul psi f _ _ hh hh
  have hh3 : ProjectedPair h3 := projected_qmul psi f _ _ hh hh2
  have hrz2 : ProjectedPair rightZ2 := projected_qmul psi f _ _ rz rz
  have hu1h2 : ProjectedPair u1h2 := projected_qmul psi f _ _
    (projected_qmul psi f _ _ lx hrz2) hh2
  have hx3 : ProjectedPair x3 := projected_qsub psi _ _
    (projected_qsub psi _ _ (projected_qmul psi f _ _ hr hr) hh3)
    (projected_qscale psi f 2 _ hu1h2)
  have hy3 : ProjectedPair
      (qsub psi (qmul psi f r (qsub psi u1h2 x3))
        (qmul psi f (qmul psi f left.y
          (qmul psi f right.z rightZ2)) h3)) :=
    projected_qsub psi _ _
      (projected_qmul psi f _ _ hr
        (projected_qsub psi _ _ hu1h2 hx3))
      (projected_qmul psi f _ _
        (projected_qmul psi f _ _ ly
          (projected_qmul psi f _ _ rz hrz2)) hh3)
  have hz3 : ProjectedPair
      (qmul psi f (qmul psi f h left.z) right.z) :=
    projected_qmul psi f _ _ (projected_qmul psi f _ _ hh lz) rz
  change ProjectedPoint
    ⟨x3, qsub psi (qmul psi f r (qsub psi u1h2 x3))
      (qmul psi f (qmul psi f left.y
        (qmul psi f right.z rightZ2)) h3),
      qmul psi f (qmul psi f h left.z) right.z⟩
  exact ⟨hx3, hy3, hz3⟩

theorem projected_qaddHost {F : Type*} [Field F] [DecidableEq F]
    (psi f : F[X]) (a : F)
    (left right : RawPoint (K := F))
    (leftProjected : ProjectedPoint left)
    (rightProjected : ProjectedPoint right) :
    ProjectedPoint (qaddHost psi f a left right) := by
  classical
  by_cases leftZero : left.z = SchoofTorsionRing.zero
  · simpa [qaddHost, leftZero] using rightProjected
  · by_cases rightZero : right.z = SchoofTorsionRing.zero
    · simpa [qaddHost, leftZero, rightZero] using leftProjected
    · by_cases sameX : qcrossX psi f left right =
        SchoofTorsionRing.zero
      · by_cases sameY : qcrossY psi f left right =
          SchoofTorsionRing.zero
        · simpa [qaddHost, leftZero, rightZero, sameX, sameY] using
            projected_qdoubleHost psi f a left leftProjected
        · simpa [qaddHost, leftZero, rightZero, sameX, sameY] using
            (projected_qinfinity (F := F))
      · simpa [qaddHost, leftZero, rightZero, sameX] using
          projected_qaddDistinct psi f left right
            leftProjected rightProjected

theorem projected_qincrement {F : Type*} [Field F] [DecidableEq F]
    (psi f : F[X]) (a : F)
    (base : RawPoint (K := F))
    (baseProjected : ProjectedPoint base) (steps : Nat) :
    ProjectedPoint (qincrement psi f a base steps) := by
  induction steps with
  | zero => simpa [qincrement] using baseProjected
  | succ steps ih =>
      simpa [qincrement] using
        projected_qaddHost psi f a
          (qincrement psi f a base steps) base ih baseProjected

theorem reached_add_operands_projected
    {F : Type*} [Field F] [DecidableEq F]
    (component : RuntimeComponent F)
    (root : F[X]) (selected : component.yRoot = some root)
    (f : F[X]) (a : F) (steps : Nat) :
    let left := qincrement component.modulus f a
      (componentBase component) steps
    let right := componentBase component
    ProjectedPair left.z ∧ ProjectedPair right.z ∧
      ProjectedPair (qcrossX component.modulus f left right) ∧
      ProjectedPair (qcrossY component.modulus f left right) ∧
      ProjectedPair left.y := by
  have base : ProjectedPoint (componentBase component) := by
    simpa [componentBase, selected] using projected_qlinearBase root
  have left : ProjectedPoint (qincrement component.modulus f a
      (componentBase component) steps) :=
    projected_qincrement component.modulus f a
      (componentBase component) base steps
  exact ⟨left.2.2, base.2.2,
    projected_qcrossX component.modulus f _ _ left base,
    projected_qcrossY component.modulus f _ _ left base,
    left.2.1⟩

end Cryptopals.SEAElkiesProjectedPairs
