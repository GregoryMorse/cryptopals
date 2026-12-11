import Mathlib.Data.List.Sort

set_option autoImplicit false
set_option Elab.async false

/-! A finite sequential source may be installed at distinct indexed visits.
The visited values are exact; all other indexes keep the supplied fallback. -/
namespace Cryptopals.FiniteVisitAssignment

def assign {α : Type*} (fallback : Nat → α) :
    List Nat → List α → Nat → α
  | [], _, index => fallback index
  | _ :: _, [], index => fallback index
  | visit :: visits, value :: values, index =>
      if index = visit then value
      else assign fallback visits values index

theorem assign_unvisited {α : Type*} (fallback : Nat → α)
    (visits : List Nat) (values : List α) (index : Nat)
    (unvisited : index ∉ visits) :
    assign fallback visits values index = fallback index := by
  induction visits generalizing values with
  | nil => simp [assign]
  | cons visit rest ih =>
      cases values with
      | nil => simp [assign]
      | cons value tail =>
          have different : index ≠ visit := by
            intro equal
            subst index
            exact unvisited (by simp)
          have tailUnvisited : index ∉ rest := by
            intro member
            exact unvisited (by simp [member])
          simp [assign, different, ih tail tailUnvisited]

theorem assign_on_visits {α : Type*} (fallback : Nat → α)
    (visits : List Nat) (values : List α)
    (distinct : visits.Nodup)
    (sameLength : visits.length = values.length) :
    visits.map (assign fallback visits values) = values := by
  induction visits generalizing values with
  | nil =>
      cases values with
      | nil => rfl
      | cons value tail => simp at sameLength
  | cons visit rest ih =>
      cases values with
      | nil => simp at sameLength
      | cons value tail =>
          have tailDistinct : rest.Nodup := (List.nodup_cons.mp distinct).2
          have visitNew : visit ∉ rest := (List.nodup_cons.mp distinct).1
          have tailLength : rest.length = tail.length := by
            simpa using sameLength
          have tailMap :
              rest.map (assign fallback (visit :: rest)
                (value :: tail)) =
                rest.map (assign fallback rest tail) := by
            apply List.map_congr_left
            intro index member
            have different : index ≠ visit := by
              intro equal
              subst index
              exact visitNew member
            simp [assign, different]
          simp only [List.map_cons]
          rw [tailMap, ih tail tailDistinct tailLength]
          simp [assign]

def assignFin {α : Type*} {slots : Nat} (fallback : Nat → α)
    (visits : List Nat) (values : List α) (slot : Fin slots) : α :=
  assign fallback visits values slot.val

def atFin {α : Type*} {slots : Nat} (draws : Fin slots → α)
    (fallback : Nat → α) (index : Nat) : α :=
  if inRange : index < slots then draws ⟨index, inRange⟩
  else fallback index

theorem assign_fin_on_visits {α : Type*} {slots : Nat}
    (fallback : Nat → α) (visits : List Nat) (values : List α)
    (distinct : visits.Nodup)
    (sameLength : visits.length = values.length)
    (inRange : ∀ index ∈ visits, index < slots) :
    visits.map (atFin (assignFin fallback visits values :
      Fin slots → α) fallback) =
      values := by
  have mapEq :
      visits.map (atFin (assignFin fallback visits values :
        Fin slots → α) fallback) =
        visits.map (assign fallback visits values) := by
    apply List.map_congr_left
    intro index member
    simp [atFin, assignFin, inRange index member]
  exact mapEq.trans (assign_on_visits fallback visits values
    distinct sameLength)

theorem assign_fin_unvisited {α : Type*} {slots : Nat}
    (fallback : Nat → α) (visits : List Nat) (values : List α)
    (slot : Fin slots) (unvisited : slot.val ∉ visits) :
    assignFin fallback visits values slot = fallback slot.val := by
  exact assign_unvisited fallback visits values slot.val unvisited

end Cryptopals.FiniteVisitAssignment
