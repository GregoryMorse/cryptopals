import SchoofProjectiveGroup

/-! A simple additive Jacobian scalar path whose full branch behavior is
    already covered by the verified host addition law. It is useful for
    certifying Schoof trace equations at any auxiliary prime. -/
namespace Cryptopals.SchoofProjectiveScalarGroup

open Cryptopals.SchoofProjective
open Cryptopals.SchoofProjectiveGroup
open Cryptopals.QuadraticTwistCount

variable {K : Type*} [Field K] [DecidableEq K]

def scaleHost (a : K) (point : Point K) : ℕ → Point K
  | 0 => infinity
  | n + 1 => addHost a (scaleHost a point n) point

theorem scaleHost_onCurve (a b : K)
    [(shortCurve a b).IsElliptic]
    (point : Point K) (twoNonzero : (2 : K) ≠ 0)
    (pointOnCurve : ∀ _h : point.z ≠ 0,
      (shortCurve a b).Nonsingular
        (point.x / point.z ^ 2) (point.y / point.z ^ 3))
    (n : ℕ) : ∀ _h : (scaleHost a point n).z ≠ 0,
      (shortCurve a b).Nonsingular
        ((scaleHost a point n).x / (scaleHost a point n).z ^ 2)
        ((scaleHost a point n).y / (scaleHost a point n).z ^ 3) := by
  induction n with
  | zero =>
      intro finite
      simp [scaleHost, infinity] at finite
  | succ n ih =>
      intro finite
      exact host_add_onCurve a b (scaleHost a point n) point
        twoNonzero ih pointOnCurve finite

theorem decode_scaleHost (a b : K)
    [(shortCurve a b).IsElliptic]
    (point : Point K) (twoNonzero : (2 : K) ≠ 0)
    (pointOnCurve : ∀ _h : point.z ≠ 0,
      (shortCurve a b).Nonsingular
        (point.x / point.z ^ 2) (point.y / point.z ^ 3))
    (n : ℕ) :
    decode a b (scaleHost a point n)
        (scaleHost_onCurve a b point twoNonzero pointOnCurve n) =
      n • decode a b point pointOnCurve := by
  induction n with
  | zero =>
      simp [scaleHost, decode, infinity]
  | succ n ih =>
      have add := decode_host_add_eq_group a b
        (scaleHost a point n) point twoNonzero
        (scaleHost_onCurve a b point twoNonzero pointOnCurve n)
        pointOnCurve
      change decode a b (addHost a (scaleHost a point n) point) _ = _
      rw [add, ih, succ_nsmul]

theorem host_scan_implies_group_equation_scalar (a b : K)
    [(shortCurve a b).IsElliptic]
    (left right image : Point K) (n : ℕ)
    (twoNonzero : (2 : K) ≠ 0)
    (leftOnCurve : ∀ _h : left.z ≠ 0,
      (shortCurve a b).Nonsingular
        (left.x / left.z ^ 2) (left.y / left.z ^ 3))
    (rightOnCurve : ∀ _h : right.z ≠ 0,
      (shortCurve a b).Nonsingular
        (right.x / right.z ^ 2) (right.y / right.z ^ 3))
    (imageOnCurve : ∀ _h : image.z ≠ 0,
      (shortCurve a b).Nonsingular
        (image.x / image.z ^ 2) (image.y / image.z ^ 3))
    (scan : samePoint (addHost a left right)
      (scaleHost a image n)) :
    decode a b left leftOnCurve + decode a b right rightOnCurve =
      n • decode a b image imageOnCurve := by
  let targetOnCurve : ∀ _h : (addHost a left right).z ≠ 0,
      (shortCurve a b).Nonsingular
        ((addHost a left right).x / (addHost a left right).z ^ 2)
        ((addHost a left right).y / (addHost a left right).z ^ 3) :=
    host_add_onCurve a b left right twoNonzero
      leftOnCurve rightOnCurve
  have decoded :=
    (samePoint_iff_decode_eq a b (addHost a left right)
      (scaleHost a image n) targetOnCurve
      (scaleHost_onCurve a b image twoNonzero imageOnCurve n)).mp scan
  rw [decode_host_add_eq_group a b left right twoNonzero
    leftOnCurve rightOnCurve,
    decode_scaleHost a b image twoNonzero imageOnCurve n] at decoded
  exact decoded

end Cryptopals.SchoofProjectiveScalarGroup
