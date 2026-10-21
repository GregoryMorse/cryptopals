import SchoofIntegerTraceRecovery

/-! Preserve the coordinate carried by the hosts' component-split exception.
The proof on `split` is erased at runtime: it records that this exact zero
test requested refinement. Erasing exceptions recovers the already verified
partial scalar/add/compare/scan program, with the same short-circuit order. -/
namespace Cryptopals.SchoofIntegerExceptions

open Cryptopals.SchoofIntegerProjective

inductive Outcome {R : Type*} (ops : Arithmetic R) (A : Type*) where
  | returned (value : A)
  | split (value : R) (failed : ops.isZero value = none)

def Outcome.erase {R A : Type*} {ops : Arithmetic R} : Outcome ops A → Option A
  | .returned value => some value
  | .split _ _ => none

def Outcome.bind {R A B : Type*} {ops : Arithmetic R}
    (first : Outcome ops A) (next : A → Outcome ops B) : Outcome ops B :=
  match first with
  | .returned value => next value
  | .split value failed => .split value failed

theorem erase_returned {R A : Type*} {ops : Arithmetic R} (value : A) :
    (Outcome.returned (ops := ops) value).erase = some value := rfl

theorem erase_bind {R A B : Type*} {ops : Arithmetic R}
    (first : Outcome ops A) (next : A → Outcome ops B) :
    (first.bind next).erase = first.erase.bind (fun value => (next value).erase) := by
  cases first <;> rfl

def check {R : Type*} (ops : Arithmetic R) (value : R) : Outcome ops Bool :=
  match tested : ops.isZero value with
  | some result => .returned result
  | none => .split value tested

theorem erase_check {R : Type*} (ops : Arithmetic R) (value : R) :
    (check ops value).erase = ops.isZero value := by
  unfold check
  split <;> simp_all only [Outcome.erase]

def doubleHost {R : Type*} (ops : Arithmetic R) (a : R)
    (point : SchoofProjective.Point R) : Outcome ops (SchoofProjective.Point R) :=
  (check ops point.z).bind fun zZero =>
    if zZero then .returned (infinity ops)
    else (check ops point.y).bind fun yZero =>
      .returned (if yZero then infinity ops else doubleFormula ops a point)

def addHost {R : Type*} (ops : Arithmetic R) (a : R)
    (left right : SchoofProjective.Point R) : Outcome ops (SchoofProjective.Point R) :=
  (check ops left.z).bind fun leftZero =>
    if leftZero then .returned right
    else (check ops right.z).bind fun rightZero =>
      if rightZero then .returned left
      else (check ops (crossX ops left right)).bind fun hZero =>
        if hZero then (check ops (crossY ops left right)).bind fun rZero =>
          if rZero then doubleHost ops a left else .returned (infinity ops)
        else .returned (addDistinctFormula ops left right)

theorem erase_doubleHost {R : Type*} (ops : Arithmetic R) (a : R)
    (point : SchoofProjective.Point R) :
    (doubleHost ops a point).erase = SchoofIntegerProjective.doubleHost ops a point := by
  simp only [doubleHost, erase_bind, erase_check]
  cases hz : ops.isZero point.z with
  | none => simp [SchoofIntegerProjective.doubleHost, hz]
  | some zZero =>
    cases zZero <;> cases hy : ops.isZero point.y <;>
      simp [SchoofIntegerProjective.doubleHost, hz, hy, erase_bind, erase_check,
        erase_returned]
    case false.some yZero => cases yZero <;> simp

theorem erase_addHost {R : Type*} (ops : Arithmetic R) (a : R)
    (left right : SchoofProjective.Point R) :
    (addHost ops a left right).erase = SchoofIntegerProjective.addHost ops a left right := by
  simp only [addHost, erase_bind, erase_check]
  cases hl : ops.isZero left.z with
  | none => simp [SchoofIntegerProjective.addHost, hl]
  | some leftZero =>
    cases leftZero with
    | true => simp [SchoofIntegerProjective.addHost, hl, erase_returned]
    | false =>
      cases hr : ops.isZero right.z with
      | none => simp [SchoofIntegerProjective.addHost, hl, hr, erase_bind, erase_check]
      | some rightZero =>
        cases rightZero with
        | true => simp [SchoofIntegerProjective.addHost, hl, hr,
            erase_bind, erase_check, erase_returned]
        | false =>
          cases hh : ops.isZero (crossX ops left right) with
          | none => simp [SchoofIntegerProjective.addHost, hl, hr, hh,
              erase_bind, erase_check]
          | some hZero =>
            cases hZero with
            | false => simp [SchoofIntegerProjective.addHost, hl, hr, hh,
                erase_bind, erase_check, erase_returned]
            | true =>
              cases hy : ops.isZero (crossY ops left right) with
              | none => simp [SchoofIntegerProjective.addHost, hl, hr, hh, hy,
                  erase_bind, erase_check]
              | some rZero => cases rZero <;>
                  simp [SchoofIntegerProjective.addHost, hl, hr, hh, hy,
                    erase_bind, erase_check, erase_doubleHost, erase_returned]

def scaleLoop {R : Type*} (ops : Arithmetic R) (a : R)
    (scalar : Nat) (acc base : SchoofProjective.Point R) :
    Outcome ops (SchoofProjective.Point R) :=
  if scalar = 0 then .returned acc
  else
    (if scalar % 2 = 1 then addHost ops a acc base else .returned acc).bind fun nextAcc =>
      (doubleHost ops a base).bind fun nextBase =>
        scaleLoop ops a (scalar / 2) nextAcc nextBase
termination_by scalar
decreasing_by omega

def scalePoint {R : Type*} (ops : Arithmetic R) (a : R)
    (scalar : Nat) (base : SchoofProjective.Point R) :
    Outcome ops (SchoofProjective.Point R) :=
  scaleLoop ops a scalar (infinity ops) base

theorem erase_scaleLoop {R : Type*} (ops : Arithmetic R) (a : R)
    (scalar : Nat) (acc base : SchoofProjective.Point R) :
    (scaleLoop ops a scalar acc base).erase =
      SchoofIntegerScalar.scaleLoop ops a scalar acc base := by
  induction scalar using Nat.strong_induction_on generalizing acc base with
  | h scalar ih =>
    by_cases empty : scalar = 0
    · simp [scaleLoop, SchoofIntegerScalar.scaleLoop, empty, erase_returned]
    · rw [scaleLoop, SchoofIntegerScalar.scaleLoop, ite_eq_right empty,
        ite_eq_right empty, erase_bind]
      have first :
          (if scalar % 2 = 1 then addHost ops a acc base else .returned acc).erase =
            (if scalar % 2 = 1 then SchoofIntegerProjective.addHost ops a acc base
              else some acc) := by
        split <;> simp only [erase_addHost, erase_returned]
      rw [first]
      congr 1
      funext nextAcc
      rw [erase_bind, erase_doubleHost]
      congr 1
      funext nextBase
      exact ih (scalar / 2) (by omega) nextAcc nextBase

theorem erase_scalePoint {R : Type*} (ops : Arithmetic R) (a : R)
    (scalar : Nat) (base : SchoofProjective.Point R) :
    (scalePoint ops a scalar base).erase =
      SchoofIntegerScalar.scalePoint ops a scalar base :=
  erase_scaleLoop ops a scalar (infinity ops) base

def samePoint {R : Type*} (ops : Arithmetic R)
    (left right : SchoofProjective.Point R) : Outcome ops Bool :=
  (check ops left.z).bind fun leftZero =>
    (check ops right.z).bind fun rightZero =>
      if leftZero then .returned rightZero
      else if rightZero then .returned false
      else (check ops (crossX ops right left)).bind fun xEqual =>
        if xEqual then check ops (crossY ops right left) else .returned false

theorem erase_samePoint {R : Type*} (ops : Arithmetic R)
    (left right : SchoofProjective.Point R) :
    (samePoint ops left right).erase = SchoofIntegerTraceScan.samePoint ops left right := by
  simp only [samePoint, SchoofIntegerTraceScan.samePoint, erase_bind, erase_check]
  congr 1
  funext leftZero
  congr 1
  funext rightZero
  cases leftZero <;> cases rightZero <;>
    simp only [Bool.false_eq_true, ↓reduceIte,
      erase_bind, erase_check, erase_returned]
  congr 1
  funext xEqual
  cases xEqual <;> simp only [Bool.false_eq_true, ↓reduceIte,
    erase_check, erase_returned]

def matchesFrom {R : Type*} (ops : Arithmetic R) (a : R)
    (target image : SchoofProjective.Point R) :
    Nat → Nat → SchoofProjective.Point R → Outcome ops (List Nat)
  | 0, _, _ => .returned []
  | remaining + 1, index, candidate =>
    (samePoint ops target candidate).bind fun isMatch =>
      let head := if isMatch then [index] else []
      if remaining = 0 then .returned head
      else (addHost ops a candidate image).bind fun next =>
        (matchesFrom ops a target image remaining (index + 1) next).bind
          (fun tail => .returned (head ++ tail))

theorem erase_matchesFrom {R : Type*} (ops : Arithmetic R) (a : R)
    (target image : SchoofProjective.Point R) (remaining index : Nat)
    (candidate : SchoofProjective.Point R) :
    (matchesFrom ops a target image remaining index candidate).erase =
      SchoofIntegerTraceScan.matchesFrom ops a target image remaining index candidate := by
  induction remaining generalizing index candidate with
  | zero => rfl
  | succ remaining ih =>
    simp only [matchesFrom, SchoofIntegerTraceScan.matchesFrom,
      erase_bind, erase_samePoint]
    congr 1
    funext isMatch
    by_cases last : remaining = 0
    · simp only [ite_eq_left last, erase_returned]
    · simp only [ite_eq_right last, erase_bind, erase_addHost]
      congr 1
      funext next
      rw [ih]
      cases SchoofIntegerTraceScan.matchesFrom ops a target image remaining (index + 1) next
        <;> rfl

def traceScan {R : Type*} (ops : Arithmetic R) (a : R)
    (characteristic ell : Nat) (point image second : SchoofProjective.Point R) :
    Outcome ops (List Nat) :=
  (scalePoint ops a (characteristic % ell) point).bind fun scaled =>
    (addHost ops a second scaled).bind fun target =>
      matchesFrom ops a target image ell 0 (infinity ops)

theorem erase_traceScan {R : Type*} (ops : Arithmetic R) (a : R)
    (characteristic ell : Nat) (point image second : SchoofProjective.Point R) :
    (traceScan ops a characteristic ell point image second).erase =
      SchoofIntegerTraceRecovery.traceScan ops a characteristic ell point image second := by
  simp only [traceScan, SchoofIntegerTraceRecovery.traceScan,
    erase_bind, erase_scalePoint]
  congr 1
  funext scaled
  rw [erase_addHost]
  congr 1
  funext target
  exact erase_matchesFrom ops a target image ell 0 (infinity ops)

end Cryptopals.SchoofIntegerExceptions
