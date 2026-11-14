import SchoofClassicalSelectorPublic

set_option autoImplicit false
set_option Elab.async false

/-! The old supplied-candidate selection contract is now instantiated by
the actual raw searches. The final candidate remains unconsumed, while
the work of finding it is retained in searchWork. No stream is a premise. -/
namespace Cryptopals.SchoofClassicalSelectionBridge

open SchoofClassicalSelectorProgram
open SchoofCounterSelectionWork (select testCost candidateCost incrementCost)

def inputs (report : Report) : List Nat := report.visited ++ [report.current]

def selection (field target modulus count : Nat) (report : Report) : SchoofCounterSelectionWork.Report :=
  select field target false (inputs report) modulus count

structure Agreement (field target modulus count : Nat) (report : Report) (values : List Nat) : Prop where
  chosen : (selection field target modulus count report).chosen = values
  visited : (selection field target modulus count report).visited = report.visited
  remaining : (selection field target modulus count report).remaining = [report.current]
  modulus_eq : (selection field target modulus count report).modulus = report.modulus
  count_eq : (selection field target modulus count report).count = count+report.appended
  tests : (selection field target modulus count report).tests = report.visited.length+1
  done : (selection field target modulus count report).done = true
  searches : (selection field target modulus count report).searches = report.visited
  work : report.work = (selection field target modulus count report).work+report.searchWork

private theorem source_step (field target current modulus count : Nat) (later : Report)
    (narrow : ¬ 2*target < modulus) :
    select field target false (current :: inputs later) modulus count =
      let selected := selection field target (if current = field then modulus else modulus*current)
        (if current = field then count else count+1) later
      if current = field then
        ⟨selected.chosen, current :: selected.visited, selected.remaining, selected.modulus,
          selected.count, selected.tests+1, selected.done,
          testCost modulus target+candidateCost field current false count 0+selected.work+4,
          current :: selected.searches⟩
      else
        ⟨current :: selected.chosen, current :: selected.visited, selected.remaining, selected.modulus,
          selected.count, selected.tests+1, selected.done,
          testCost modulus target+candidateCost field current false count 0+incrementCost count+selected.work+6,
          current :: selected.searches⟩ := by
  rw [select]
  dsimp only
  rw [ite_eq_right narrow]
  by_cases same : current = field
  · simp only [ite_eq_left same]
    rfl
  · simp only [ite_eq_right same]
    rfl

private theorem stopped_agrees (field target current modulus count : Nat) (wide : 2*target < modulus) :
    Agreement field target modulus count ⟨.ok [], current, modulus, 0, 0, [], 0, 0, testCost modulus target⟩ [] := by
  constructor <;> simp only [selection, inputs, List.nil_append, select, ite_eq_left wide,
    List.length_nil, Nat.add_zero, Nat.zero_add]

attribute [local irreducible] loop SchoofNextPrimeProgram.compute

theorem loop_agrees (csharp : Bool) (field target fuel current modulus count : Nat) (values : List Nat)
    (returned : (loop csharp field target fuel current modulus count).result = .ok values) :
    Agreement field target modulus count (loop csharp field target fuel current modulus count) values := by
  induction fuel generalizing current modulus count values with
  | zero =>
      by_cases wide : 2*target < modulus
      · rw [stopped csharp field target 0 current modulus count wide] at returned ⊢
        have equal := Except.ok.inj returned
        subst values
        exact stopped_agrees field target current modulus count wide
      · have impossible : Except.error SchoofNextPrimeProgram.Failure.exhausted = (Except.ok values : Except SchoofNextPrimeProgram.Failure (List Nat)) := by
          simpa only [loop, ite_eq_right wide] using returned
        cases impossible
  | succ fuel ih =>
      by_cases wide : 2*target < modulus
      · rw [stopped csharp field target (fuel+1) current modulus count wide] at returned ⊢
        have equal := Except.ok.inj returned
        subst values
        exact stopped_agrees field target current modulus count wide
      · cases found : (SchoofNextPrimeProgram.compute csharp (current : Int)).result with
        | error reason =>
            have impossible : Except.error reason = (Except.ok values : Except SchoofNextPrimeProgram.Failure (List Nat)) := by
              simpa only [loop, ite_eq_right wide, found] using returned
            cases impossible
        | ok next =>
            by_cases same : current = field
            · have tailReturned : (loop csharp field target fuel next modulus count).result = .ok values := by
                simpa only [loop, ite_eq_right wide, found, ite_eq_left same] using returned
              have later := ih next modulus count values tailReturned
              have step := source_step field target current modulus count (loop csharp field target fuel next modulus count) wide
              simp only [inputs, ite_eq_left same] at step
              rw [loop]
              simp only [ite_eq_right wide, found, ite_eq_left same]
              constructor
              all_goals
                simp only [selection, inputs, List.cons_append]
                rw [step]
                simp only [Nat.add_zero, List.length_cons]
              · exact later.chosen
              · exact congrArg (current :: ·) later.visited
              · exact later.remaining
              · exact later.modulus_eq
              · exact later.count_eq
              · have tests := later.tests
                omega
              · exact later.done
              · exact congrArg (current :: ·) later.searches
              · have work := later.work
                omega
            · cases tailReturned : (loop csharp field target fuel next (modulus*current) (count+1)).result with
              | error reason =>
                  have impossible : Except.error reason = (Except.ok values : Except SchoofNextPrimeProgram.Failure (List Nat)) := by
                    simpa only [loop, ite_eq_right wide, found, ite_eq_right same, tailReturned, Except.map] using returned
                  cases impossible
              | ok tail =>
                  have equal : current :: tail = values := by
                    have accepted : (Except.ok (current :: tail) : Except SchoofNextPrimeProgram.Failure (List Nat)) = .ok values := by
                      simpa only [loop, ite_eq_right wide, found, ite_eq_right same, tailReturned, Except.map] using returned
                    exact Except.ok.inj accepted
                  subst values
                  have later := ih next (modulus*current) (count+1) tail tailReturned
                  have step := source_step field target current modulus count (loop csharp field target fuel next (modulus*current) (count+1)) wide
                  simp only [inputs, ite_eq_right same] at step
                  rw [loop]
                  simp only [ite_eq_right wide, found, ite_eq_right same]
                  constructor
                  all_goals
                    simp only [selection, inputs, List.cons_append]
                    rw [step]
                    simp only [List.length_cons]
                  · exact congrArg (current :: ·) later.chosen
                  · exact congrArg (current :: ·) later.visited
                  · exact later.remaining
                  · exact later.modulus_eq
                  · have counted := later.count_eq
                    omega
                  · have tests := later.tests
                    omega
                  · exact later.done
                  · exact congrArg (current :: ·) later.searches
                  · have work := later.work
                    omega

theorem compute_agrees (csharp : Bool) (field target cutoff : Nat) (values : List Nat)
    (completed : SchoofClassicalSelectorPublic.Completed csharp field target cutoff values) :
    Agreement field target 1 0 (compute csharp field target) values :=
  loop_agrees csharp field target (allowance target) 2 1 0 values completed.meaning.returned

end Cryptopals.SchoofClassicalSelectionBridge
