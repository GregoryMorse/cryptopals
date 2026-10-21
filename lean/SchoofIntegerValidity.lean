import SchoofIntegerExceptions

/-! A reached-coordinate invariant for the complete exception-preserving
trace attempt. Bounds/canonicality can be instantiated as `valid`: no list
of visited branches or guessed exceptional coordinates is assumed. -/
namespace Cryptopals.SchoofIntegerValidity

open Cryptopals.SchoofIntegerProjective
open Cryptopals.SchoofIntegerExceptions

structure Closed {R : Type*} (ops : Arithmetic R) (valid : R → Prop) : Prop where
  zero : valid ops.zero
  one : valid ops.one
  add : ∀ left right, valid left → valid right → valid (ops.add left right)
  neg : ∀ value, valid value → valid (ops.neg value)
  mul : ∀ left right, valid left → valid right → valid (ops.mul left right)
  scale : ∀ value scalar, valid value → valid (ops.scale value scalar)

structure PointValid {R : Type*} (valid : R → Prop)
    (point : SchoofProjective.Point R) : Prop where
  x : valid point.x
  y : valid point.y
  z : valid point.z

def Safe {R A : Type*} {ops : Arithmetic R}
    (valid : R → Prop) (post : A → Prop) : Outcome ops A → Prop
  | .returned value => post value
  | .split value _ => valid value

private theorem safe_bind {R A B : Type*} {ops : Arithmetic R}
    {valid : R → Prop} {post : B → Prop} {intermediate : A → Prop}
    (first : Outcome ops A) (next : A → Outcome ops B)
    (firstSafe : Safe valid intermediate first)
    (nextSafe : ∀ value, intermediate value → Safe valid post (next value)) :
    Safe valid post (first.bind next) := by
  cases first with
  | returned value => exact nextSafe value firstSafe
  | split value failed => exact firstSafe

private theorem check_safe {R : Type*} (ops : Arithmetic R) (valid : R → Prop)
    (value : R) (valueValid : valid value) :
    Safe valid (fun _ => True) (check ops value) := by
  unfold check
  split <;> simp_all only [Safe]

theorem infinity_valid {R : Type*} (ops : Arithmetic R) (valid : R → Prop)
    (closed : Closed ops valid) : PointValid valid (infinity ops) :=
  ⟨closed.zero, closed.one, closed.zero⟩

theorem doubleFormula_valid {R : Type*} (ops : Arithmetic R) (valid : R → Prop)
    (closed : Closed ops valid) (a : R) (aValid : valid a)
    (point : SchoofProjective.Point R) (pointValid : PointValid valid point) :
    PointValid valid (doubleFormula ops a point) := by
  obtain ⟨hx, hy, hz⟩ := pointValid
  constructor <;> dsimp only [doubleFormula, Arithmetic.sub]
  all_goals repeat' first | assumption | apply closed.add | apply closed.neg | apply closed.mul | apply closed.scale

theorem crossX_valid {R : Type*} (ops : Arithmetic R) (valid : R → Prop)
    (closed : Closed ops valid) (left right : SchoofProjective.Point R)
    (leftValid : PointValid valid left) (rightValid : PointValid valid right) :
    valid (crossX ops left right) := by
  obtain ⟨lx, ly, lz⟩ := leftValid
  obtain ⟨rx, ry, rz⟩ := rightValid
  dsimp only [crossX, Arithmetic.sub]
  repeat' first | assumption | apply closed.add | apply closed.neg | apply closed.mul

theorem crossY_valid {R : Type*} (ops : Arithmetic R) (valid : R → Prop)
    (closed : Closed ops valid) (left right : SchoofProjective.Point R)
    (leftValid : PointValid valid left) (rightValid : PointValid valid right) :
    valid (crossY ops left right) := by
  obtain ⟨lx, ly, lz⟩ := leftValid
  obtain ⟨rx, ry, rz⟩ := rightValid
  dsimp only [crossY, Arithmetic.sub]
  repeat' first | assumption | apply closed.add | apply closed.neg | apply closed.mul

theorem addDistinctFormula_valid {R : Type*} (ops : Arithmetic R) (valid : R → Prop)
    (closed : Closed ops valid) (left right : SchoofProjective.Point R)
    (leftValid : PointValid valid left) (rightValid : PointValid valid right) :
    PointValid valid (addDistinctFormula ops left right) := by
  obtain ⟨lx, ly, lz⟩ := leftValid
  obtain ⟨rx, ry, rz⟩ := rightValid
  constructor <;> dsimp only [addDistinctFormula, crossX, crossY, Arithmetic.sub]
  all_goals repeat' first | assumption | apply closed.add | apply closed.neg | apply closed.mul | apply closed.scale

theorem doubleHost_safe {R : Type*} (ops : Arithmetic R) (valid : R → Prop)
    (closed : Closed ops valid) (a : R) (aValid : valid a)
    (point : SchoofProjective.Point R) (pointValid : PointValid valid point) :
    Safe valid (PointValid valid) (SchoofIntegerExceptions.doubleHost ops a point) := by
  unfold SchoofIntegerExceptions.doubleHost
  apply safe_bind (intermediate := fun _ => True) _ _
    (check_safe ops valid point.z pointValid.z)
  intro zZero _
  cases zZero with
  | true => exact infinity_valid ops valid closed
  | false =>
    apply safe_bind (intermediate := fun _ => True) _ _
      (check_safe ops valid point.y pointValid.y)
    intro yZero _
    cases yZero with
    | true => exact infinity_valid ops valid closed
    | false => exact doubleFormula_valid ops valid closed a aValid point pointValid

theorem addHost_safe {R : Type*} (ops : Arithmetic R) (valid : R → Prop)
    (closed : Closed ops valid) (a : R) (aValid : valid a)
    (left right : SchoofProjective.Point R)
    (leftValid : PointValid valid left) (rightValid : PointValid valid right) :
    Safe valid (PointValid valid) (SchoofIntegerExceptions.addHost ops a left right) := by
  unfold SchoofIntegerExceptions.addHost
  apply safe_bind (intermediate := fun _ => True) _ _
    (check_safe ops valid left.z leftValid.z)
  intro leftZero _
  cases leftZero with
  | true => exact rightValid
  | false =>
    apply safe_bind (intermediate := fun _ => True) _ _
      (check_safe ops valid right.z rightValid.z)
    intro rightZero _
    cases rightZero with
    | true => exact leftValid
    | false =>
      apply safe_bind (intermediate := fun _ => True) _ _
        (check_safe ops valid _ (crossX_valid ops valid closed left right leftValid rightValid))
      intro hZero _
      cases hZero with
      | false => exact addDistinctFormula_valid ops valid closed left right leftValid rightValid
      | true =>
        apply safe_bind (intermediate := fun _ => True) _ _
          (check_safe ops valid _ (crossY_valid ops valid closed left right leftValid rightValid))
        intro rZero _
        cases rZero with
        | false => exact infinity_valid ops valid closed
        | true => exact doubleHost_safe ops valid closed a aValid left leftValid

theorem scaleLoop_safe {R : Type*} (ops : Arithmetic R) (valid : R → Prop)
    (closed : Closed ops valid) (a : R) (aValid : valid a) (scalar : Nat)
    (acc base : SchoofProjective.Point R)
    (accValid : PointValid valid acc) (baseValid : PointValid valid base) :
    Safe valid (PointValid valid) (SchoofIntegerExceptions.scaleLoop ops a scalar acc base) := by
  induction scalar using Nat.strong_induction_on generalizing acc base with
  | h scalar ih =>
    rw [SchoofIntegerExceptions.scaleLoop]
    split
    · exact accValid
    · apply safe_bind (intermediate := PointValid valid)
      · split
        · exact addHost_safe ops valid closed a aValid acc base accValid baseValid
        · exact accValid
      · intro nextAcc nextAccValid
        apply safe_bind (intermediate := PointValid valid) _ _
          (doubleHost_safe ops valid closed a aValid base baseValid)
        intro nextBase nextBaseValid
        exact ih (scalar / 2) (by omega) nextAcc nextBase nextAccValid nextBaseValid

theorem samePoint_safe {R : Type*} (ops : Arithmetic R) (valid : R → Prop)
    (closed : Closed ops valid) (left right : SchoofProjective.Point R)
    (leftValid : PointValid valid left) (rightValid : PointValid valid right) :
    Safe valid (fun _ => True) (SchoofIntegerExceptions.samePoint ops left right) := by
  unfold SchoofIntegerExceptions.samePoint
  apply safe_bind (intermediate := fun _ => True) _ _
    (check_safe ops valid left.z leftValid.z)
  intro leftZero _
  apply safe_bind (intermediate := fun _ => True) _ _
    (check_safe ops valid right.z rightValid.z)
  intro rightZero _
  cases leftZero <;> cases rightZero <;> try trivial
  apply safe_bind (intermediate := fun _ => True) _ _
    (check_safe ops valid _ (crossX_valid ops valid closed right left rightValid leftValid))
  intro xEqual _
  cases xEqual with
  | false => trivial
  | true =>
    exact check_safe ops valid _ (crossY_valid ops valid closed right left rightValid leftValid)

theorem matchesFrom_safe {R : Type*} (ops : Arithmetic R) (valid : R → Prop)
    (closed : Closed ops valid) (a : R) (aValid : valid a)
    (target image : SchoofProjective.Point R)
    (targetValid : PointValid valid target) (imageValid : PointValid valid image)
    (remaining index : Nat) (candidate : SchoofProjective.Point R)
    (candidateValid : PointValid valid candidate) :
    Safe valid (fun _ => True)
      (SchoofIntegerExceptions.matchesFrom ops a target image remaining index candidate) := by
  induction remaining generalizing index candidate with
  | zero => trivial
  | succ remaining ih =>
    rw [SchoofIntegerExceptions.matchesFrom]
    apply safe_bind (intermediate := fun _ => True) _ _
      (samePoint_safe ops valid closed target candidate targetValid candidateValid)
    intro isMatch _
    dsimp only
    split
    · trivial
    · apply safe_bind (intermediate := PointValid valid) _ _
        (addHost_safe ops valid closed a aValid candidate image candidateValid imageValid)
      intro next nextValid
      apply safe_bind (intermediate := fun _ => True) _ _
        (ih (index + 1) next nextValid)
      intro _ _
      trivial

/-- Every exception in the actual reached trace attempt carries a valid
coordinate. It also records the exact failed zero test, by `Outcome.split`. -/
theorem traceScan_safe {R : Type*} (ops : Arithmetic R) (valid : R → Prop)
    (closed : Closed ops valid) (a : R) (aValid : valid a)
    (characteristic ell : Nat) (point image second : SchoofProjective.Point R)
    (pointValid : PointValid valid point) (imageValid : PointValid valid image)
    (secondValid : PointValid valid second) :
    Safe valid (fun _ => True)
      (SchoofIntegerExceptions.traceScan ops a characteristic ell point image second) := by
  unfold SchoofIntegerExceptions.traceScan SchoofIntegerExceptions.scalePoint
  apply safe_bind (intermediate := PointValid valid) _ _
    (scaleLoop_safe ops valid closed a aValid (characteristic % ell)
      (infinity ops) point (infinity_valid ops valid closed) pointValid)
  intro scaled scaledValid
  apply safe_bind (intermediate := PointValid valid) _ _
    (addHost_safe ops valid closed a aValid second scaled secondValid scaledValid)
  intro target targetValid
  exact matchesFrom_safe ops valid closed a aValid target image targetValid imageValid
    ell 0 (infinity ops) (infinity_valid ops valid closed)

end Cryptopals.SchoofIntegerValidity
