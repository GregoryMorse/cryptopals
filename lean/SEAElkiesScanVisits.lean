import SEAElkiesScanProgram

set_option autoImplicit false

/-! A complete scan derives its row/addition trajectory from the actual
reference program. It is not an assumed successful callback transcript.
Exactly one fewer addition is reached than rows on a nonempty completion. -/
namespace Cryptopals.SEAElkiesScanVisits

open SchoofPointRuntime SEAElkiesScanProgram

variable {p height width : Nat} [Fact (Nat.Prime p)]

inductive Completed (ctx : Context p height width) (ell : Nat) (low : List Int)
    (leading : Int) (input : List Int) (frobenius seed : Point) :
    List Nat → Point → List Nat → List Nat → Nat → Nat → Prop
  | done (current : Point) (history : List Nat) : Completed ctx ell low leading input frobenius seed [] current history history 0 0
  | last (scalar : Nat) (current : Point) (history saved : List Nat)
      (row : SEAElkiesSignedRowWork.reference ctx ell scalar low leading frobenius current history=.ok (some saved)) :
      Completed ctx ell low leading input frobenius seed [scalar] current history saved 1 0
  | step (scalar nextScalar : Nat) (rest : List Nat) (current next : Point) (history saved result : List Nat)
      (row : SEAElkiesSignedRowWork.reference ctx ell scalar low leading frobenius current history=.ok (some saved))
      (advance : SchoofPointAdditionWork.addReference ctx input current seed=.ok next)
      (rows additions : Nat)
      (tail : Completed ctx ell low leading input frobenius seed (nextScalar::rest) next saved result rows additions) :
      Completed ctx ell low leading input frobenius seed (scalar::nextScalar::rest) current history result (rows+1) (additions+1)

theorem completed_counts (ctx : Context p height width) (ell : Nat) (low : List Int)
    (leading : Int) (input : List Int) (frobenius seed current : Point)
    (indices : List Nat) (history result : List Nat) (rows additions : Nat)
    (complete : Completed ctx ell low leading input frobenius seed indices current history result rows additions) :
    rows=indices.length ∧ additions=indices.length-1 := by
  induction complete with
  | done => simp
  | last => simp
  | step scalar nextScalar rest current next history saved result row advance rows additions tail ih =>
      simp only [List.length_cons] at *
      omega

theorem completed_returns (ctx : Context p height width) (ell : Nat) (low : List Int)
    (leading : Int) (input : List Int) (frobenius seed current : Point)
    (indices : List Nat) (history result : List Nat) (rows additions : Nat)
    (complete : Completed ctx ell low leading input frobenius seed indices current history result rows additions) :
    reference ctx ell low leading input frobenius seed indices current history=.ok (some result) := by
  induction complete with
  | done => rfl
  | last scalar current history saved row => simp [reference,row,Except.bind]
  | step scalar nextScalar rest current next history saved result row advance rows additions tail ih =>
      rw [reference,row]
      simpa only [Except.bind,List.isEmpty_cons,Bool.false_eq_true,ite_false,advance] using ih

theorem returned_completed (ctx : Context p height width) (ell : Nat) (low : List Int)
    (leading : Int) (input : List Int) (frobenius seed current : Point)
    (indices : List Nat) (history result : List Nat)
    (returned : reference ctx ell low leading input frobenius seed indices current history=.ok (some result)) :
    Completed ctx ell low leading input frobenius seed indices current history result indices.length (indices.length-1) := by
  induction indices generalizing current history with
  | nil =>
      have same : history=result := Option.some.inj (Except.ok.inj returned)
      subst result
      exact .done current history
  | cons scalar rest ih =>
      cases row : SEAElkiesSignedRowWork.reference ctx ell scalar low leading frobenius current history with
      | error value => simp [reference,row,Except.bind] at returned
      | ok answer =>
          cases answer with
          | none => simp [reference,row,Except.bind] at returned
          | some saved =>
              cases rest with
              | nil =>
                  have same : saved=result := by simpa [reference,row,Except.bind] using returned
                  subst result
                  exact .last scalar current history saved row
              | cons nextScalar tail =>
                  cases advance : SchoofPointAdditionWork.addReference ctx input current seed with
                  | error value => simp [reference,row,advance,Except.bind] at returned
                  | ok next =>
                      have later : reference ctx ell low leading input frobenius seed (nextScalar::tail) next saved=.ok (some result) := by
                        simpa [reference,row,advance,Except.bind] using returned
                      have trace := Completed.step scalar nextScalar tail current next history saved result row advance
                        (nextScalar::tail).length ((nextScalar::tail).length-1) (ih next saved later)
                      simpa only [List.length_cons,Nat.add_sub_cancel,Nat.succ_sub_one] using trace

theorem returned_range (ctx : Context p height width) (ell : Nat) (low : List Int)
    (leading : Int) (input : List Int) (frobenius seed current : Point)
    (indices : List Nat) (legal : ∀ scalar ∈ indices, 0 < scalar ∧ 2*scalar < ell)
    (history result : List Nat) (range : ∀ value ∈ history, 0 < value ∧ value < ell)
    (returned : reference ctx ell low leading input frobenius seed indices current history=.ok (some result)) :
    ∀ value ∈ result, 0 < value ∧ value < ell := by
  have trace := returned_completed ctx ell low leading input frobenius seed current indices history result returned
  generalize rowCount : indices.length=visits at trace
  generalize advanceCount : visits-1=additions at trace
  induction trace with
  | done => exact range
  | last scalar current history saved row =>
      have domain := legal scalar List.mem_cons_self
      exact SEAElkiesSignedRowWork.returned_range ctx ell scalar domain.1 domain.2 low leading frobenius current history saved range row
  | step scalar nextScalar rest current next history saved result row advance rows additions tail ih =>
      have domain := legal scalar List.mem_cons_self
      have savedRange := SEAElkiesSignedRowWork.returned_range ctx ell scalar domain.1 domain.2 low leading frobenius current history saved range row
      have counts := completed_counts ctx ell low leading input frobenius seed next (nextScalar::rest) saved result rows additions tail
      exact ih (fun value member => legal value (List.mem_cons_of_mem scalar member)) savedRange
        (completed_returns ctx ell low leading input frobenius seed next (nextScalar::rest) saved result rows additions tail)
        counts.1.symm (by omega)

theorem reference_error (ctx : Context p height width) (ell : Nat) (low : List Int)
    (leading : Int) (input : List Int) (frobenius seed current : Point)
    (indices : List Nat) (history : List Nat) (value : Value)
    (failed : reference ctx ell low leading input frobenius seed indices current history=.error value) :
    uncached ctx value=none := by
  induction indices generalizing current history with
  | nil => cases failed
  | cons scalar rest ih =>
      cases row : SEAElkiesSignedRowWork.reference ctx ell scalar low leading frobenius current history with
      | error split =>
          have same : split=value := by simpa [reference,row,Except.bind] using failed
          subst value
          exact SEAElkiesSignedRowWork.reference_error ctx ell scalar low leading frobenius current history split row
      | ok answer =>
          cases answer with
          | none => simp [reference,row,Except.bind] at failed
          | some saved =>
              by_cases empty : rest.isEmpty=true
              · exact ih current saved (by simpa only [reference,row,Except.bind,empty,ite_true] using failed)
              · cases advance : SchoofPointAdditionWork.addReference ctx input current seed with
                | error split =>
                    have same : split=value := by simpa only [reference,row,Except.bind,empty,Bool.false_eq_true,ite_false,advance,Except.error.injEq] using failed
                    subst value
                    exact SchoofPointAdditionWork.add_split_query ctx input current seed split advance
                | ok next =>
                    exact ih next saved (by simpa only [reference,row,Except.bind,empty,Bool.false_eq_true,ite_false,advance] using failed)

end Cryptopals.SEAElkiesScanVisits
