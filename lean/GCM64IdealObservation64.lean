import GCM64FiniteController

set_option autoImplicit false

namespace Cryptopals.GCM64IdealObservation64

open GF128Rabin GCM64RankRefinement GCM64FiniteController

/-- The exact Boolean observation associated with the finite linear model. -/
noncomputable def idealObservation (actual : GF128Bit.Word) (tweak : Nat) : Bool :=
  decide (keyEffect tweak (wordToField actual) = 0)

theorem ideal_correct (actual : GF128Bit.Word) :
    GCM64TerminalReadout.Correct actual (idealObservation actual) := by
  intro tweak _
  simp [idealObservation]

/-- Every word is recovered in the exact finite observation model. -/
theorem ideal_recover_exact (actual : GF128Bit.Word) :
    (recover (idealObservation actual)).answer = some actual :=
  recover_correct actual (idealObservation actual) (ideal_correct actual)

/-- The concrete finite controller's query and round caps also hold here. -/
theorem ideal_recover_resources (actual : GF128Bit.Word) :
    (recover (idealObservation actual)).queries ≤ 16646018 ∧
      (recover (idealObservation actual)).rounds ≤ 127 :=
  ⟨recover_query_cap (idealObservation actual), recover_round_cap (idealObservation actual)⟩

/-- Exhaustion and wrong recovery are impossible for every word in this model. -/
theorem ideal_bad_event_empty :
    {actual : GF128Bit.Word |
      (recover (idealObservation actual)).answer ≠ some actual} = ∅ :=
  whole_bad_event_empty idealObservation ideal_correct

end Cryptopals.GCM64IdealObservation64
