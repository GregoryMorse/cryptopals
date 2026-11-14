import Solution3_23

set_option autoImplicit false
set_option Elab.async false

namespace Cryptopals.MTCloneObservation

open MersenneTwister MTClone

def states (state : Window) : Nat → Window
  | 0 => state
  | count + 1 => advance (states state count)

theorem states_advance (state : Window) (count : Nat) :
    states (advance state) count = advance (states state count) := by
  induction count with
  | zero => rfl
  | succ count ih => simp only [states, ih]

theorem output_at (state : Window) (count index : Nat) (within : index < count) :
    (outputs state count)[index]'(by rw [outputs_length]; exact within) =
      temper (recurrence (states state index)) := by
  induction count generalizing state index with
  | zero => omega
  | succ count ih =>
      cases index with
      | zero => rfl
      | succ index =>
          have previous := ih (advance state) index (by omega)
          simpa only [outputs, List.getElem_cons_succ, states, states_advance] using previous

theorem retained_history (state : Window) (start count index : Nat)
    (inside : index + count < 624) :
    (states state (start + count))[index]'(by omega) =
      (states state start)[index + count] := by
  induction count generalizing index with
  | zero => simp
  | succ count ih =>
      have before : index < 623 := by omega
      have retained := advance_retains_history (states state (start + count)) ⟨index, before⟩
      rw [Nat.add_succ, states]
      rw [retained]
      have shifted := ih (index + 1) (by omega)
      simpa only [Nat.add_assoc, Nat.add_comm 1 count] using shifted

theorem captured_state_at (state : Window) (index : Nat) (within : index < 624) :
    (states state 624)[index] = recurrence (states state index) := by
  have shifted := retained_history state (index + 1) (623 - index) index (by omega)
  have total : index + 1 + (623 - index) = 624 := by omega
  have last : index + (623 - index) = 623 := by omega
  have atLast : (states state 624)[index] = (states state (index + 1))[623] := by
    simpa only [total, last] using shifted
  exact atLast.trans (advance_last (states state index))

/-- Each entry is an actual observation, not a supplied tempered state. -/
def observations (state : Window) : Window :=
  Vector.ofFn fun index : Fin 624 =>
    (outputs state 624)[index.val]'(by rw [outputs_length]; exact index.isLt)

theorem observations_are_capture (state : Window) :
    observations state = capture (states state 624) := by
  apply Vector.ext
  intro index within
  simp only [observations, Vector.getElem_ofFn, capture, Vector.getElem_map]
  rw [output_at state 624 index within, captured_state_at state index within]

theorem clone_actual_observations (state : Window) :
    clone (observations state) = states state 624 := by
  rw [observations_are_capture, clone_capture]

theorem outputs_split (state : Window) (first second : Nat) :
    outputs state (first + second) = outputs state first ++ outputs (states state first) second := by
  induction first generalizing state with
  | zero => simp only [Nat.zero_add, outputs, states, List.nil_append]
  | succ first ih =>
      simp only [Nat.succ_add, outputs, ih, List.cons_append, states, states_advance]

theorem clone_predicts_after_observation (state : Window) (count : Nat) :
    outputs (clone (observations state)) count = (outputs state (624 + count)).drop 624 := by
  have dropped : (outputs state 624).drop 624 = [] := by
    simpa only [outputs_length] using (List.drop_length (l := outputs state 624))
  rw [clone_actual_observations, outputs_split, List.drop_append, dropped]
  simp only [outputs_length, Nat.sub_self, List.drop_zero, List.nil_append]

end Cryptopals.MTCloneObservation
