import CollisionExpandableController

set_option autoImplicit false
set_option Elab.async false

namespace Cryptopals.CollisionExpandableSelection

open CollisionJouxController

/-- Read the binary expansion from the highest remaining place to the
lowest, subtracting its value exactly when that place is set. -/
def choices : Nat → Nat → List Bool
  | 0, _ => []
  | levels + 1, extra =>
      if extra < 2 ^ levels then false :: choices levels extra
      else true :: choices levels (extra - 2 ^ levels)

def value : List Bool → Nat
  | [] => 0
  | bit :: rest => (if bit then 2 ^ rest.length else 0) + value rest

theorem choices_count (levels extra : Nat) : (choices levels extra).length = levels := by
  induction levels generalizing extra with
  | zero => rfl
  | succ levels ih =>
      simp only [choices]
      split <;> simp only [List.length_cons, ih]

theorem choices_value (levels extra : Nat) (inside : extra < 2 ^ levels) :
    value (choices levels extra) = extra := by
  induction levels generalizing extra with
  | zero =>
      simp only [Nat.pow_zero] at inside
      have zero : extra = 0 := by omega
      subst extra
      rfl
  | succ levels ih =>
      have powStep : 2 ^ (levels + 1) = 2 ^ levels + 2 ^ levels := by
        rw [Nat.pow_succ]; omega
      rw [powStep] at inside
      by_cases lower : extra < 2 ^ levels
      · simp [choices, lower, value, ih extra lower]
      · have remaining : extra - 2 ^ levels < 2 ^ levels := by omega
        simp only [choices, ite_eq_right lower, value, choices_count, ↓reduceIte,
          ih (extra - 2 ^ levels) remaining]
        omega

theorem selected_length (stages : List (List Block × List Block))
    (sized : ExpandableFull.wellSized stages) (extra : Nat) (inside : extra < 2 ^ stages.length) :
    (ExpandableFull.selected stages (choices stages.length extra)).length = stages.length + extra := by
  induction stages generalizing extra with
  | nil =>
      have zero : extra = 0 := by simpa using inside
      simp [ExpandableFull.selected, zero]
  | cons stage rest ih =>
      rcases stage with ⟨short, long⟩
      obtain ⟨shortLength, longLength, restSized⟩ := sized
      have powStep : 2 ^ (rest.length + 1) = 2 ^ rest.length + 2 ^ rest.length := by
        rw [Nat.pow_succ]; omega
      simp only [List.length_cons] at inside ⊢
      rw [powStep] at inside
      by_cases lower : extra < 2 ^ rest.length
      · simp only [choices, ite_eq_left lower]
        change (short ++ ExpandableFull.selected rest (choices rest.length extra)).length = _
        rw [List.length_append, shortLength, ih restSized extra lower]
        omega
      · have remaining : extra - 2 ^ rest.length < 2 ^ rest.length := by omega
        simp only [choices, ite_eq_right lower]
        change (long ++ ExpandableFull.selected rest (choices rest.length (extra - 2 ^ rest.length))).length = _
        rw [List.length_append, longLength, ih restSized (extra - 2 ^ rest.length) remaining]
        omega

def expandTo (stages : List (List Block × List Block)) (wanted : Nat) : List Block :=
  ExpandableFull.selected stages (choices stages.length (wanted - stages.length))

theorem generated_expand_to {State : Type} [DecidableEq State]
    (compress : State → Block → State) (encode : State → Nat) (injective : Function.Injective encode)
    (first rounds levels level wanted : Nat) (initial : State)
    (report : CollisionExpandableController.Report State)
    (returned : CollisionExpandableController.build compress encode first rounds levels level initial = some report)
    (inside : levels ≤ wanted ∧ wanted < levels + 2 ^ levels) :
    (expandTo report.stages wanted).length = wanted ∧
    Joux.iterate compress initial (expandTo report.stages wanted) = report.state := by
  obtain ⟨count, valid, sized, final, _⟩ :=
    CollisionExpandableController.build_sound compress encode injective first rounds levels level initial report returned
  have bounded : wanted - report.stages.length < 2 ^ report.stages.length := by rw [count]; omega
  constructor
  · have length := selected_length report.stages sized (wanted - report.stages.length) bounded
    change (ExpandableFull.selected _ _).length = _
    rw [length, count]
    omega
  · exact (ExpandableFull.selected_reaches compress initial report.stages _ valid (choices_count _ _)).trans final

end Cryptopals.CollisionExpandableSelection
