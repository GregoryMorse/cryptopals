import BoundedSearchBudget
import Mathlib.Tactic.Linarith

set_option autoImplicit false
set_option Elab.async false

namespace Cryptopals.TwistWeightedWork60

/-- Instrument the actual first-match control flow. Failed attempts retain
their entire cost; a successful head does not charge unexecuted tail work. -/
def scan {α β : Type} (test : α → Option β) (cost : α → Nat) :
    List α → Option β × (Nat × Nat)
  | [] => (none,(0,0))
  | first :: rest =>
      match test first with
      | some answer => (some answer,(1,cost first))
      | none =>
          let later := scan test cost rest
          (later.1,(later.2.1+1,later.2.2+cost first))

theorem answer {α β : Type} (test : α → Option β) (cost : α → Nat) (values : List α) :
    (scan test cost values).1 = (BoundedSearchBudget.firstSomeCount test values).1 := by
  induction values with
  | nil => rfl
  | cons first rest ih =>
      cases returned : test first <;> simp only [scan, BoundedSearchBudget.firstSomeCount, returned, ih]

theorem attempts {α β : Type} (test : α → Option β) (cost : α → Nat) (values : List α) :
    (scan test cost values).2.1 = (BoundedSearchBudget.firstSomeCount test values).2 := by
  induction values with
  | nil => rfl
  | cons first rest ih =>
      cases returned : test first <;> simp only [scan, BoundedSearchBudget.firstSomeCount, returned, ih]

theorem work_le_sum {α β : Type} (test : α → Option β) (cost : α → Nat) (values : List α) :
    (scan test cost values).2.2 ≤ (values.map cost).sum := by
  induction values with
  | nil => exact le_refl _
  | cons first rest ih =>
      cases returned : test first <;> simp only [scan, returned, List.map_cons, List.sum_cons] <;> omega

theorem work_bound {α β : Type} (test : α → Option β) (cost : α → Nat) (values : List α) (limit : Nat)
    (bounded : ∀ value ∈ values, cost value ≤ limit) :
    (scan test cost values).2.2 ≤ values.length * limit := by
  have all : (values.map cost).sum ≤ values.length * limit := by
    induction values with
    | nil => simp
    | cons first rest ih =>
        have head := bounded first (by simp)
        have tail := ih (fun value member => bounded value (by simp [member]))
        simp only [List.map_cons, List.sum_cons, List.length_cons]
        nlinarith
  exact (work_le_sum test cost values).trans all

theorem all_failed_work {α β : Type} (test : α → Option β) (cost : α → Nat) (values : List α)
    (failed : (scan test cost values).1 = none) :
    (scan test cost values).2.1 = values.length ∧ (scan test cost values).2.2 = (values.map cost).sum := by
  induction values with
  | nil => exact ⟨rfl,rfl⟩
  | cons first rest ih =>
      cases returned : test first with
      | some value => simp only [scan, returned] at failed; cases failed
      | none =>
          have later : (scan test cost rest).1 = none := by simpa only [scan, returned] using failed
          have tail := ih later
          simp only [scan, returned, List.length_cons, List.map_cons, List.sum_cons, tail.1, tail.2, Nat.add_comm]
          exact ⟨True.intro,True.intro⟩

end Cryptopals.TwistWeightedWork60
