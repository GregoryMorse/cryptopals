import RC4ReferenceHostSelector
import RC4ReferencePowerLoop

set_option autoImplicit false

/-! The explicit runner-up scan used by the manual Python/C# score route.
The initializer is another byte's score, never zero: scores can be negative.
The resulting integer gap is equivalent to the existing strict certificate. -/
namespace Cryptopals.RC4HostMargin56

open RC4ReferenceHostSelector

abbrev Byte := Fin 256
abbrev Histogram := Byte → Nat

def manualWinner (counts reference : Histogram) : Byte :=
  (List.finRange 256).foldl (fun current next =>
    if RC4ReferencePowerLoop.scoreLoop counts reference current <
      RC4ReferencePowerLoop.scoreLoop counts reference next then next else current) 0

theorem loop_score_eq_model (counts reference : Histogram) :
    RC4ReferencePowerLoop.scoreLoop counts reference = score counts reference := by
  funext candidate
  exact RC4ReferencePowerLoop.score_loop_eq_host counts reference candidate

theorem manual_winner_eq_model (counts reference : Histogram) :
    manualWinner counts reference = winner counts reference := by
  rw [manualWinner, winner, loop_score_eq_model]
  rfl

def otherByte (selected : Byte) : Byte := if selected = 0 then 1 else 0

theorem other_byte_ne (selected : Byte) : otherByte selected ≠ selected := by
  by_cases zero : selected = 0
  · simp [otherByte, zero]
  · simpa only [otherByte, ite_eq_right zero] using Ne.symm zero

def runnerUp (counts reference : Histogram) (selected : Byte) : Int :=
  (((List.finRange 256).filter fun rival => rival ≠ selected).map
    (score counts reference)).foldl max (score counts reference (otherByte selected))

theorem fold_max_lt (values : List Int) (initial bound : Int) :
    values.foldl max initial < bound ↔
      initial < bound ∧ ∀ value ∈ values, value < bound := by
  induction values generalizing initial with
  | nil => simp
  | cons head tail ih =>
    simp only [List.foldl_cons, ih, max_lt_iff, List.forall_mem_cons]
    tauto

theorem runner_up_lt_iff (counts reference : Histogram) (selected : Byte) (bound : Int) :
    runnerUp counts reference selected < bound ↔
      ∀ rival : Byte, rival ≠ selected → score counts reference rival < bound := by
  rw [runnerUp, fold_max_lt]
  constructor
  · intro bounded rival different
    apply bounded.2
    exact List.mem_map.mpr ⟨rival, by simp [different], rfl⟩
  · intro bounded
    refine ⟨bounded (otherByte selected) (other_byte_ne selected), ?_⟩
    intro value member
    obtain ⟨rival, rivalMember, same⟩ := List.mem_map.mp member
    rw [← same]
    exact bounded rival (by simpa using rivalMember)

def margin (counts reference : Histogram) (selected : Byte) : Int :=
  score counts reference selected - runnerUp counts reference selected

def manualMargin (counts reference : Histogram) : Int :=
  let selected := manualWinner counts reference
  RC4ReferencePowerLoop.scoreLoop counts reference selected -
    ((((List.finRange 256).filter fun rival => rival ≠ selected).map
      (RC4ReferencePowerLoop.scoreLoop counts reference)).foldl max
        (RC4ReferencePowerLoop.scoreLoop counts reference (otherByte selected)))

theorem manual_margin_eq_model (counts reference : Histogram) :
    manualMargin counts reference = margin counts reference (winner counts reference) := by
  simp only [manualMargin, manual_winner_eq_model, loop_score_eq_model, margin, runnerUp]

theorem margin_guard_iff_certificate (counts reference : Histogram) (n : Nat) (selected : Byte) :
    2 * (n : Int) * 8193 < margin counts reference selected ↔
      RC4ReferenceHostDecision.certificate counts reference n selected := by
  have arithmetic : 2 * (n : Int) * 8193 < margin counts reference selected ↔
      runnerUp counts reference selected < score counts reference selected - 2 * (n : Int) * 8193 := by
    unfold margin
    omega
  rw [arithmetic, runner_up_lt_iff]
  unfold RC4ReferenceHostDecision.certificate
  simp only [score]
  constructor <;> intro bounded rival different <;>
    have := bounded rival different <;> omega

theorem winner_margin_nonnegative (counts reference : Histogram) :
    0 ≤ margin counts reference (winner counts reference) := by
  have bounded : runnerUp counts reference (winner counts reference) <
      score counts reference (winner counts reference) + 1 :=
    (runner_up_lt_iff _ _ _ _).mpr (fun rival _ => by have := winner_max counts reference rival; omega)
  unfold margin
  omega

end Cryptopals.RC4HostMargin56
