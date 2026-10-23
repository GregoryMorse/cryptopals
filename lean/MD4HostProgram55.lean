import MD4HostEarlyProgram55
import MD4HostSelector55

set_option autoImplicit false
set_option maxHeartbeats 2200000

/-! Compose the source's actual early correction guards, six c5 branches,
three b5 branches, guard-free late stages and reset-based Naito selector.
This is an algorithmic refinement; Python/C# AST/compiler semantics and
machine failures are not axiomatized. -/
namespace Cryptopals.MD4HostProgram55

abbrev Block := Vector (BitVec 32) 16
abbrev Result := Nat×Block

open MD4HostEarlyProgram55

def program (initial : Block) : Option Block :=
  (beforeC5 initial).bind fun before =>
  (c5 before).bind fun beforeB5 =>
  (b5 beforeB5).map MD4ExecutableSource55.hostLate

theorem program_eq_source (initial : Block) : program initial=MD4ExecutableSource55.sourceProgram initial := by
  obtain ⟨beforeB5,beforeA6,stages,ranB5,source⟩ := MD4ExecutableSource55.source_program_uses_host_late initial
  unfold program
  rw [before_c5_eq_source,Option.bind_some,c5_of_stages _ _ stages,Option.bind_some,b5_eq_checked,ranB5,source]
  rfl

theorem program_completes (initial : Block) : ∃ prepared,program initial=some prepared := by
  obtain ⟨prepared,returned,_,_⟩ := MD4ExecutableSource55.source_program_succeeds_with_path_and_shields initial
  exact ⟨prepared,by rw [program_eq_source,returned]⟩

theorem every_program_trial_has_actual_cache (initial : Block) :
    ∃ prepared,program initial=some prepared ∧ ∀ index,
      MD4HostSelector55.cachedSecondRound prepared index=
        MD4SecondRound55.secondPrefix (MD4NaitoSearch55.trial prepared index) 16 := by
  obtain ⟨prepared,returned,_,shields⟩ := MD4ExecutableSource55.source_program_succeeds_with_path_and_shields initial
  refine ⟨prepared,(program_eq_source initial).trans returned,?_⟩
  intro index
  have preserved := MD4NaitoSearch55.trial_preserves_through_c6_of_free_shields prepared index
    shields.1 shields.2.1 shields.2.2
  exact MD4HostSelector55.cached_second_round_eq_full prepared index preserved.1

def rawAttempt (initial : Block) : Option Result :=
  (program initial).bind MD4HostSelector55.hostSelection

def verifiedAttempt (initial : Block) : Option Result :=
  (rawAttempt initial).bind fun result =>
    if MD4NaitoSearch55.verifiedPair result.2 then some result else none

theorem raw_attempt_eq_selected (initial : Block) : rawAttempt initial=
    (MD4ExecutableSource55.sourceProgram initial).bind MD4NaitoSearch55.selectCandidate := by
  have selector : MD4HostSelector55.hostSelection=MD4NaitoSearch55.selectCandidate :=
    funext MD4HostSelector55.host_selection_eq_model
  exact congrArg₂ (@Option.bind Block Result) (program_eq_source initial) selector

theorem raw_attempt_is_collision (initial : Block) (index : Nat) (candidate : Block)
    (returned : rawAttempt initial=some (index,candidate)) : MD4NaitoSearch55.acceptedPair candidate := by
  have selected : (MD4ExecutableSource55.sourceProgram initial).bind MD4NaitoSearch55.selectCandidate=
      some (index,candidate) := (raw_attempt_eq_selected initial).symm.trans returned
  obtain ⟨prepared,preparedRun,selection⟩ := Option.bind_eq_some_iff.mp selected
  exact MD4WangExecutableSuccess55.source_program_selected_is_collision initial prepared index candidate preparedRun selection

theorem outer_verifier_never_rejects (initial : Block) : verifiedAttempt initial=rawAttempt initial := by
  cases returned : rawAttempt initial with
  | none => simp only [verifiedAttempt,returned,Option.bind_none]
  | some result =>
    have valid := raw_attempt_is_collision initial result.1 result.2 returned
    simp only [verifiedAttempt,returned,Option.bind_some,MD4NaitoSearch55.verifiedPair,decide_eq_true valid,ite_true]

end Cryptopals.MD4HostProgram55
