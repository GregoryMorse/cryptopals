import SEAFastReliability59
import SEAManualSquareRoot59

set_option autoImplicit false
set_option maxHeartbeats 2400000

/-! Close the remaining point-input boundary of the fast counting model.
The source scans min(p,bitlength(p)) x-coordinates, uses the bounded manual
Tonelli program, retains points found before exhaustion, and skips the
point scan at zero matching budget. Every actual returned root constructs
a genuine point; the count is total even when the resulting list is empty. -/
namespace Cryptopals.SEAFastNativeCount59

open SchoofPreparedHost SEACyclicKernelFrobenius59 SEAManualSquareRoot59
open SEAFastCount59 SEAFastReliability59 MeasureTheory

noncomputable def liftX (p : Nat) [Fact (Nat.Prime p)] (a b : Int)
    [(QuadraticTwistCount.shortCurve (a:ZMod p) (b:ZMod p)).IsElliptic]
    (large : 3<p) (x : Nat) : Except Unit (Option (QuadraticTwistCount.shortCurve (a:ZMod p) (b:ZMod p)).Point) :=
  match returned : manualRoot p (Nat.size p) ((x:ZMod p)^3+(a:ZMod p)*x+b) with
  | .error _ => .error ()
  | .ok none => .ok none
  | .ok (some y) => .ok (some (.some (x:ZMod p) (y:ZMod p) (by
      apply WeierstrassCurve.Affine.equation_iff_nonsingular.mp
      apply (QuadraticTwistCount.shortCurve_equation_iff _ _ _ _).mpr
      exact (manual_root_sound p (by omega) (Nat.size p) _ y returned).1)))

noncomputable def scanPoints (p : Nat) [Fact (Nat.Prime p)] (a b : Int)
    [(QuadraticTwistCount.shortCurve (a:ZMod p) (b:ZMod p)).IsElliptic]
    (large : 3<p) : List Nat → List (QuadraticTwistCount.shortCurve (a:ZMod p) (b:ZMod p)).Point
  | [] => []
  | x::rest => match liftX p a b large x with
    | .error _ => []
    | .ok none => scanPoints p a b large rest
    | .ok (some point) => point::scanPoints p a b large rest

noncomputable def matchingPoints (p : Nat) [Fact (Nat.Prime p)] (a b : Int)
    [(QuadraticTwistCount.shortCurve (a:ZMod p) (b:ZMod p)).IsElliptic]
    (large : 3<p) (budget : Nat) : List (QuadraticTwistCount.shortCurve (a:ZMod p) (b:ZMod p)).Point :=
  if budget=0 then [] else scanPoints p a b large (List.range (min p (Nat.size p)))

theorem scan_points_length (p : Nat) [Fact (Nat.Prime p)] (a b : Int)
    [(QuadraticTwistCount.shortCurve (a:ZMod p) (b:ZMod p)).IsElliptic]
    (large : 3<p) (coordinates : List Nat) : (scanPoints p a b large coordinates).length≤coordinates.length := by
  induction coordinates with
  | nil => simp [scanPoints]
  | cons x rest ih =>
    simp only [scanPoints,List.length_cons]
    cases returned : liftX p a b large x with
    | error error => simp
    | ok result => cases result <;> simp_all <;> omega

theorem matching_points_length (p : Nat) [Fact (Nat.Prime p)] (a b : Int)
    [(QuadraticTwistCount.shortCurve (a:ZMod p) (b:ZMod p)).IsElliptic]
    (large : 3<p) (budget : Nat) : (matchingPoints p a b large budget).length≤Nat.size p := by
  by_cases zero : budget=0
  · simp [matchingPoints,zero]
  · rw [matchingPoints,ite_eq_right zero]
    exact (scan_points_length p a b large _).trans (by simp)

noncomputable def count (backend : Backend) (p terms : Nat) [Fact (Nat.Prime p)] [DecidableEq (Ω p)]
    (a b : Int) [(QuadraticTwistCount.shortCurve (a:ZMod p) (b:ZMod p)).IsElliptic]
    (large : 3<p) (integerRelation : Bool) (budget : Nat) : Option Int :=
  recoverOrder backend p terms a b large integerRelation (matchingPoints p a b large budget) budget

theorem count_correct (backend : Backend) (p terms : Nat) [Fact (Nat.Prime p)] [DecidableEq (Ω p)]
    (a b : Int) [(QuadraticTwistCount.shortCurve (a:ZMod p) (b:ZMod p)).IsElliptic]
    (large : 3<p) (integerRelation : Bool) (budget : Nat) :
    count backend p terms a b large integerRelation budget=
      some (Nat.card (QuadraticTwistCount.shortCurve (a:ZMod p) (b:ZMod p)).Point:Int) :=
  recover_order_correct backend p terms a b large integerRelation _ budget

theorem zero_budget_completes (backend : Backend) (p terms : Nat) [Fact (Nat.Prime p)] [DecidableEq (Ω p)]
    (a b : Int) [(QuadraticTwistCount.shortCurve (a:ZMod p) (b:ZMod p)).IsElliptic]
    (large : 3<p) (integerRelation : Bool) :
    count backend p terms a b large integerRelation 0=
      some (Nat.card (QuadraticTwistCount.shortCurve (a:ZMod p) (b:ZMod p)).Point:Int) :=
  count_correct backend p terms a b large integerRelation 0

theorem native_backends_agree (p terms : Nat) [Fact (Nat.Prime p)] [DecidableEq (Ω p)]
    (a b : Int) [(QuadraticTwistCount.shortCurve (a:ZMod p) (b:ZMod p)).IsElliptic]
    (large : 3<p) (integerRelation : Bool) (budget : Nat) :
    count .python p terms a b large integerRelation budget=count .csharp p terms a b large integerRelation budget := by
  rw [count_correct,count_correct]

theorem native_failure_probability_zero {Choice : Type*} [MeasurableSpace Choice] (μ : Measure Choice)
    (backend : Choice → Backend) (p : Nat) [Fact (Nat.Prime p)] [DecidableEq (Ω p)]
    (a b : Int) [(QuadraticTwistCount.shortCurve (a:ZMod p) (b:ZMod p)).IsElliptic]
    (large : 3<p) (terms : Choice → Nat) (integerRelation : Choice → Bool) (budget : Choice → Nat) :
    μ {choice | count (backend choice) p (terms choice) a b large (integerRelation choice) (budget choice)≠
      some (Nat.card (QuadraticTwistCount.shortCurve (a:ZMod p) (b:ZMod p)).Point:Int)}=0 := by
  change μ {choice | recoverOrder (backend choice) p (terms choice) a b large (integerRelation choice)
    (matchingPoints p a b large (budget choice)) (budget choice)≠_}=0
  exact failure_probability_zero μ backend p a b large terms integerRelation _ budget

end Cryptopals.SEAFastNativeCount59
