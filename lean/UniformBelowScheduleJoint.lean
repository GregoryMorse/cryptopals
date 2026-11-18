import UniformBelowSchedule
import Mathlib.Data.List.Induction
import Mathlib.Algebra.BigOperators.Group.List.Basic

set_option autoImplicit false

/-! The joint count for arbitrary per-request events in a fixed schedule.
Each event can include any accepted word, exhaustion, or a consumption count. -/
namespace Cryptopals.UniformBelowScheduleJoint

open FiniteStoppedWindow UniformBelowSource UniformBelowStoppedWindow UniformBelowSchedule

structure Specification where
  request : Request
  event : Sample → Prop

def satisfies : List Specification → List Sample → Prop
  | [], [] => True
  | spec :: specs, output :: outputs => spec.event output ∧ satisfies specs outputs
  | _, _ => False

private theorem satisfies_append (specs : List Specification) (outputs : List Sample)
    (sameLength : specs.length = outputs.length) (spec : Specification) (output : Sample) :
    satisfies (specs ++ [spec]) (outputs ++ [output]) ↔ satisfies specs outputs ∧ spec.event output := by
  induction specs generalizing outputs with
  | nil =>
    have empty : outputs = [] := List.length_eq_zero_iff.mp sameLength.symm
    simp [empty, satisfies]
  | cons head tail ih =>
    cases outputs with
    | nil => simp at sameLength
    | cons first rest =>
      have tailLength : tail.length = rest.length := by simpa using sameLength
      simp only [List.cons_append, satisfies, ih rest tailLength, and_assoc]

private theorem budget_append (front back : List Request) :
    budget (front ++ back) = budget front + budget back := by
  induction front with
  | nil => simp [budget]
  | cons head tail ih => simp [budget, ih, Nat.add_assoc]

noncomputable def localCount {α : Type*} (encode : α → Nat) (spec : Specification) : Nat :=
  Nat.card {block : Words α spec.request.attempts //
    spec.event (sampleWords encode spec.request.bound spec.request.attempts block)}

noncomputable def jointCount {α : Type*} (total : Nat) (encode : α → Nat) (specs : List Specification) : Nat :=
  Nat.card {words : Words α total // satisfies specs (runWords encode (specs.map Specification.request) words).outputs}

private theorem joint_count_append {α : Type*} {total : Nat} (encode : α → Nat)
    (specs : List Specification) (spec : Specification)
    (available : budget (specs.map Specification.request) + spec.request.attempts ≤ total) :
    jointCount total encode (specs ++ [spec]) * Nat.card α ^ spec.request.attempts =
      jointCount total encode specs * localCount encode spec := by
  let requests := specs.map Specification.request
  let history := fun prior : Run => satisfies specs prior.outputs
  let joined := fun words : Words α total => history (runWords encode requests words) ∧
    spec.event (nextSample encode requests spec.request words)
  have sameEvent (words : Words α total) :
      satisfies (specs ++ [spec]) (runWords encode ((specs ++ [spec]).map Specification.request) words).outputs ↔
        joined words := by
    simp only [List.map_append, List.map_cons, List.map_nil, run_words_append_request]
    apply satisfies_append
    unfold runWords
    rw [run_outputs_length, List.length_map]
  have countEquality : jointCount total encode (specs ++ [spec]) = Nat.card {words // joined words} :=
    Nat.card_congr (Equiv.subtypeEquivRight sameEvent)
  rw [countEquality]
  exact next_request_count encode requests spec.request available history spec.event

theorem joint_count {α : Type*} {total : Nat} (encode : α → Nat) (specs : List Specification)
    (available : budget (specs.map Specification.request) ≤ total) :
    jointCount total encode specs * Nat.card α ^ budget (specs.map Specification.request) =
      Nat.card α ^ total * (specs.map (localCount encode)).prod := by
  induction specs using List.reverseRecOn with
  | nil =>
    have full : jointCount total encode [] = Nat.card (Words α total) :=
      Nat.card_congr (Equiv.subtypeUnivEquiv (fun _ => True.intro))
    simp [full, budget, Nat.card_fun]
  | append_singleton front spec ih =>
    simp only [List.map_append, List.map_cons, List.map_nil, budget_append, budget, Nat.add_zero] at available ⊢
    have frontFits := (Nat.le_add_right _ _).trans available
    have step := joint_count_append encode front spec available
    calc
      _ = (jointCount total encode (front ++ [spec]) * Nat.card α ^ spec.request.attempts) *
          Nat.card α ^ budget (front.map Specification.request) := by rw [Nat.pow_add]; ac_rfl
      _ = (jointCount total encode front * Nat.card α ^ budget (front.map Specification.request)) *
          localCount encode spec := by rw [step]; ac_rfl
      _ = _ := by
        rw [ih frontFits]
        simp only [List.prod_append, List.prod_cons, List.prod_nil, mul_one]
        ac_rfl

end Cryptopals.UniformBelowScheduleJoint
