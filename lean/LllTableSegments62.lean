import LllDecisionTables62
import LllTraceVerification62

set_option autoImplicit false

/-! Structural, composable finite segments of the decision-table checker.
An accepted sequence of bounded cache certificates lifts to the original
complete source checker. No intermediate cache is trusted merely because
it was emitted by a numerical generator. -/
namespace Cryptopals.LllTableSegments62

open LllReductionState62 LllDecisionTables62 LllIterationTrace62

def follow {m : Nat} (tables : Tables m) (index : Nat) (records : List (Round m)) : Option (Tables m × Nat) :=
  match records with
  | [] => some (tables, index)
  | record :: tail =>
    if record.row.val = index then
      (LllDecisionTables62.round tables record).bind (fun next => follow next.1 next.2 tail)
    else none

theorem follow_append {m : Nat} (tables : Tables m) (index : Nat) (front back : List (Round m)) :
    follow tables index (front ++ back) = (follow tables index front).bind (fun next => follow next.1 next.2 back) := by
  induction front generalizing tables index with
  | nil => rfl
  | cons record tail ih =>
    simp only [List.cons_append, follow]
    by_cases same : record.row.val = index
    · simp only [same, ite_true]
      cases checked : LllDecisionTables62.round tables record with
      | none => rfl
      | some next => simpa only [Option.bind_some] using ih next.1 next.2
    · simp only [same, ite_false, Option.bind_none]

theorem follow_composes {m : Nat} (tables middle finalTables : Tables m) (start center finish : Nat)
    (front back : List (Round m)) (first : follow tables start front = some (middle, center))
    (second : follow middle center back = some (finalTables, finish)) :
    follow tables start (front ++ back) = some (finalTables, finish) := by
  rw [follow_append, first, Option.bind_some, second]

theorem follow_lifts {m n : Nat} (state : State m n) (index : Nat) (records : List (Round m))
    (final : Tables m × Nat) (accepted : follow (project state) index records = some final) (ended : m ≤ final.2) :
    ∃ result : State m n × Nat, LllTraceVerification62.check state index records = some result ∧
      result.2 = records.length ∧ project result.1 = final.1 := by
  induction records generalizing state index final with
  | nil =>
    have same := Option.some.inj accepted
    subst final
    exact ⟨(state, 0), by simp only [LllTraceVerification62.check, ended, ite_true], rfl, rfl⟩
  | cons record tail ih =>
    simp only [follow] at accepted
    split at accepted
    · rename_i sameIndex
      cases checked : LllDecisionTables62.round (project state) record with
      | none => simp only [checked, Option.bind_none, reduceCtorEq] at accepted
      | some next =>
        simp only [checked, Option.bind_some] at accepted
        obtain ⟨actual, actualCheck, same⟩ := round_lifts state record next checked
        have tailAccepted : follow (project actual.1) actual.2 tail = some final := by
          have sameTables : project actual.1 = next.1 := congrArg Prod.fst same
          have sameIndex : actual.2 = next.2 := congrArg Prod.snd same
          rw [sameTables, sameIndex]
          exact accepted
        obtain ⟨result, rest, count, last⟩ := ih actual.1 actual.2 final tailAccepted ended
        refine ⟨(result.1, result.2 + 1), ?_, by simp only [List.length_cons, count], last⟩
        simp only [LllTraceVerification62.check, sameIndex, ite_true, actualCheck, rest, Option.map_some]
    · simp only [reduceCtorEq] at accepted

theorem full_source_accepts {m n : Nat} (state : State m n) (index : Nat) (records : List (Round m))
    (final : Tables m × Nat) (accepted : follow (project state) index records = some final) (ended : m ≤ final.2) :
    (LllTraceVerification62.check state index records).isSome = true := by
  obtain ⟨result, checked, _, _⟩ := follow_lifts state index records final accepted ended
  simp only [checked, Option.isSome_some]

def equal {m : Nat} (left right : Tables m) : Bool :=
  decide (∀ row, left.norms row = right.norms row) &&
    decide (∀ row column, left.mu row column = right.mu row column)

theorem equal_iff {m : Nat} (left right : Tables m) : equal left right = true ↔ left = right := by
  constructor
  · intro accepted
    obtain ⟨norms, coefficients⟩ := Bool.and_eq_true_iff.mp accepted
    have normsEq := funext (of_decide_eq_true norms)
    have muEq := funext (fun row => funext (of_decide_eq_true coefficients row))
    cases left
    cases right
    congr
  · rintro rfl
    simp only [equal, implies_true, decide_true, Bool.and_self]

def certificate {m : Nat} (tables : Tables m) (index : Nat) (records : List (Round m))
    (finalTables : Tables m) (finish : Nat) : Bool :=
  match follow tables index records with
  | none => false
  | some final => decide (final.2 = finish) && equal final.1 finalTables

theorem certificate_sound {m : Nat} (tables : Tables m) (index : Nat) (records : List (Round m))
    (finalTables : Tables m) (finish : Nat) (accepted : certificate tables index records finalTables finish = true) :
    follow tables index records = some (finalTables, finish) := by
  unfold certificate at accepted
  cases checked : follow tables index records with
  | none => simp only [checked, Bool.false_eq_true] at accepted
  | some final =>
    simp only [checked] at accepted
    obtain ⟨sameIndex, sameTables⟩ := Bool.and_eq_true_iff.mp accepted
    have same : final = (finalTables, finish) := Prod.ext ((equal_iff _ _).mp sameTables) (of_decide_eq_true sameIndex)
    simp only [same]

theorem certificate_complete {m : Nat} (tables : Tables m) (index : Nat) (records : List (Round m))
    (finalTables : Tables m) (finish : Nat) (accepted : follow tables index records = some (finalTables, finish)) :
    certificate tables index records finalTables finish = true := by
  have same := (equal_iff finalTables finalTables).mpr rfl
  simp only [certificate, accepted, same, decide_true, Bool.and_self]

theorem certificate_append {m : Nat} (tables middle finalTables : Tables m) (start center finish : Nat)
    (front back : List (Round m)) (first : certificate tables start front middle center = true)
    (second : certificate middle center back finalTables finish = true) :
    certificate tables start (front ++ back) finalTables finish = true :=
  certificate_complete tables start (front ++ back) finalTables finish
    (follow_composes tables middle finalTables start center finish front back
      (certificate_sound tables start front middle center first) (certificate_sound middle center back finalTables finish second))

theorem certified_full_source {m n : Nat} (state : State m n) (index : Nat) (records : List (Round m))
    (tables finalTables : Tables m) (finish : Nat) (initial : project state = tables)
    (accepted : certificate tables index records finalTables finish = true) (ended : m ≤ finish) :
    (LllTraceVerification62.check state index records).isSome = true := by
  have checked := certificate_sound tables index records finalTables finish accepted
  rw [← initial] at checked
  exact full_source_accepts state index records (finalTables, finish) checked ended

end Cryptopals.LllTableSegments62
