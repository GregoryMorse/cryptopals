import SchoofIntegerOperations

/-! Successful source-shaped scalar loops refine certified group scalar
multiplication. All conditional additions, base doublings and bit shifts
are retained, including the final base doubling performed by the hosts. -/
namespace Cryptopals.SchoofIntegerScalar

open Cryptopals.SchoofIntegerProjective
open Cryptopals.SchoofProjectiveScale
open Cryptopals.QuadraticTwistCount

def scaleLoop {R : Type*} (ops : Arithmetic R) (a : R)
    (scalar : Nat) (acc base : SchoofProjective.Point R) :
    Option (SchoofProjective.Point R) :=
  if scalar = 0 then some acc
  else
    (if scalar % 2 = 1 then SchoofIntegerProjective.addHost ops a acc base
      else some acc).bind fun nextAcc =>
      (SchoofIntegerProjective.doubleHost ops a base).bind fun nextBase =>
        scaleLoop ops a (scalar / 2) nextAcc nextBase
termination_by scalar
decreasing_by omega

def scalePoint {R : Type*} (ops : Arithmetic R) (a : R)
    (scalar : Nat) (base : SchoofProjective.Point R) :
    Option (SchoofProjective.Point R) :=
  scaleLoop ops a scalar (SchoofIntegerProjective.infinity ops) base

theorem scaleLoop_meaning {R K : Type*} [Field K] [DecidableEq K]
    (ops : Arithmetic R) (denote : R → K) (laws : Laws ops denote)
    (a : R) (b : K) [(shortCurve (denote a) b).IsElliptic]
    (twoNonzero : (2 : K) ≠ 0) (scalar : Nat)
    (acc base result : SchoofProjective.Point R)
    (certAcc certBase : Certified (denote a) b)
    (accMeaning : mapPoint denote acc = certAcc.raw)
    (baseMeaning : mapPoint denote base = certBase.raw)
    (returned : scaleLoop ops a scalar acc base = some result) :
    mapPoint denote result =
      (SchoofProjectiveScale.scaleLoop twoNonzero scalar certAcc certBase).raw := by
  induction scalar using Nat.strong_induction_on generalizing acc base certAcc certBase with
  | h scalar ih =>
    by_cases empty : scalar = 0
    · subst scalar
      have resultEq : result = acc := by simpa [scaleLoop] using returned.symm
      simpa [SchoofProjectiveScale.scaleLoop, resultEq] using accMeaning
    · rw [scaleLoop, ite_eq_right empty] at returned
      obtain ⟨nextAcc, accReturned, afterAcc⟩ := Option.bind_eq_some_iff.mp returned
      obtain ⟨nextBase, baseReturned, afterBase⟩ := Option.bind_eq_some_iff.mp afterAcc
      let certNextAcc := if scalar % 2 = 1 then
        SchoofProjectiveScale.add twoNonzero certAcc certBase else certAcc
      let certNextBase := SchoofProjectiveScale.double twoNonzero certBase
      have accNextMeaning : mapPoint denote nextAcc = certNextAcc.raw := by
        by_cases bit : scalar % 2 = 1
        · rw [ite_eq_left bit] at accReturned
          rw [addHost_meaning ops denote laws a acc base nextAcc accReturned,
            accMeaning, baseMeaning]
          simp only [certNextAcc, ite_eq_left bit, SchoofProjectiveScale.add]
        · rw [ite_eq_right bit] at accReturned
          have nextEq : nextAcc = acc := (Option.some.inj accReturned).symm
          simpa only [certNextAcc, ite_eq_right bit, nextEq] using accMeaning
      have baseNextMeaning : mapPoint denote nextBase = certNextBase.raw := by
        rw [doubleHost_meaning ops denote laws a base nextBase baseReturned,
          baseMeaning]
        rfl
      have recursive := ih (scalar / 2) (by omega) nextAcc nextBase
        certNextAcc certNextBase accNextMeaning baseNextMeaning afterBase
      rw [SchoofProjectiveScale.scaleLoop, ite_eq_right empty]
      exact recursive

theorem scalePoint_meaning {R K : Type*} [Field K] [DecidableEq K]
    (ops : Arithmetic R) (denote : R → K) (laws : Laws ops denote)
    (a : R) (b : K) [(shortCurve (denote a) b).IsElliptic]
    (twoNonzero : (2 : K) ≠ 0) (scalar : Nat)
    (base result : SchoofProjective.Point R)
    (certBase : Certified (denote a) b)
    (baseMeaning : mapPoint denote base = certBase.raw)
    (returned : scalePoint ops a scalar base = some result) :
    mapPoint denote result =
      (SchoofProjectiveScale.scale twoNonzero scalar certBase).raw := by
  exact scaleLoop_meaning ops denote laws a b twoNonzero scalar
    (SchoofIntegerProjective.infinity ops) base result
    (SchoofProjectiveScale.zero (denote a) b) certBase
    (infinity_meaning ops denote laws) baseMeaning returned

end Cryptopals.SchoofIntegerScalar
