import Fault66FirstSuccessSplit
import Mathlib.Tactic

set_option autoImplicit false
set_option Elab.async false

/-! Executable counters for the short-circuit candidate scan. One candidate
is charged on each visited point; one oracle query is charged exactly when
the public classifier returns a target bit. -/
namespace Cryptopals.Fault66FirstSuccessCost

open Cryptopals.FaultOracle
open Cryptopals.Fault66FirstSuccessSplit

def scanWithCounts {G : Type}
    (target : G → Option Bool) (observe : G → Bool) :
    List G → Option Bool × Nat × Nat
  | [] => (none, 0, 0)
  | point :: rest =>
      match target point with
      | none =>
          let tail := scanWithCounts target observe rest
          (tail.1, tail.2.1 + 1, tail.2.2)
      | some bit =>
          if observe point then (some (!bit), 1, 1)
          else
            let tail := scanWithCounts target observe rest
            (tail.1, tail.2.1 + 1, tail.2.2 + 1)

theorem scan_with_counts_result {G : Type}
    (target : G → Option Bool) (observe : G → Bool)
    (tape : List G) :
    (scanWithCounts target observe tape).1 =
      scan target observe tape := by
  induction tape with
  | nil => rfl
  | cons point rest ih =>
      cases classified : target point with
      | none => simp [scanWithCounts, scan, classified, ih]
      | some bit =>
          cases accepted : observe point with
          | false => simp [scanWithCounts, scan, classified, accepted, ih]
          | true => simp [scanWithCounts, scan, classified, accepted]

theorem scan_with_counts_bounds {G : Type}
    (target : G → Option Bool) (observe : G → Bool)
    (tape : List G) :
    (scanWithCounts target observe tape).2.2 ≤
      (scanWithCounts target observe tape).2.1 ∧
    (scanWithCounts target observe tape).2.1 ≤ tape.length := by
  induction tape with
  | nil => simp [scanWithCounts]
  | cons point rest ih =>
      cases classified : target point with
      | none =>
          simp only [scanWithCounts, classified, List.length_cons]
          omega
      | some bit =>
          cases accepted : observe point with
          | false =>
              simp only [scanWithCounts, classified, accepted,
                Bool.false_eq_true, ↓reduceIte, List.length_cons]
              omega
          | true => simp [scanWithCounts, classified, accepted]

theorem scan_with_counts_consumed_length {G : Type}
    (target : G → Option Bool) (observe : G → Bool)
    (tape : List G) :
    (scanWithCounts target observe tape).2.1 =
      (firstSuccessSplit target observe tape).1.length := by
  induction tape with
  | nil => rfl
  | cons point rest ih =>
      cases classified : target point with
      | none =>
          simp [scanWithCounts, firstSuccessSplit, scan,
            classified, ih]
      | some bit =>
          cases accepted : observe point with
          | false =>
              simp [scanWithCounts, firstSuccessSplit, scan,
                classified, accepted, ih]
          | true =>
              simp [scanWithCounts, firstSuccessSplit, scan,
                classified, accepted]

end Cryptopals.Fault66FirstSuccessCost
