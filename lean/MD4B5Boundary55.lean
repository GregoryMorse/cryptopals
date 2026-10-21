import MD4StateShift55

set_option autoImplicit false

namespace Cryptopals.MD4B5Boundary55

open Cryptopals.MD4ModificationCore
open Cryptopals.MD4StateShift55
abbrev Word := BitVec 32

/-- The register after step 15 still contains the a4 output from step 12. -/
theorem final_first_round_contains_a4 (state : Cryptopals.MD4.State)
    (block : Vector Word 16) :
    (firstRoundPrefix state block 16)[0] =
      (firstRoundPrefix state block 13)[1] := by
  have expansion := congrArg (fun state : Cryptopals.MD4.State => state[0])
    (first_four_expansion state block 12)
  simpa only [shift_four_first] using expansion

/-- If the state before m12 and the final first-round state are both
    unchanged, then m12 itself cannot change. This explains why b5 needs
    Naito's earlier-word compensation rather than four following repairs. -/
theorem m12_must_remain_if_prefix_and_final_match
    (state : Cryptopals.MD4.State) (left right : Vector Word 16)
    (before : firstRoundPrefix state left 12 =
      firstRoundPrefix state right 12)
    (after : firstRoundPrefix state left 16 =
      firstRoundPrefix state right 16) :
    left[12] = right[12] := by
  have outputEq : (firstRoundPrefix state left 13)[1] =
      (firstRoundPrefix state right 13)[1] := by
    have coordinate := congrArg (fun state : Cryptopals.MD4.State => state[0]) after
    rwa [final_first_round_contains_a4 state left,
      final_first_round_contains_a4 state right] at coordinate
  change (Cryptopals.MD4.roundStep
    (firstRoundPrefix state left 12) 0 12 left)[1] =
    (Cryptopals.MD4.roundStep
      (firstRoundPrefix state right 12) 0 12 right)[1] at outputEq
  rw [← before, first_round_step_output, first_round_step_output,
    first_round_read left 12 (by decide),
    first_round_read right 12 (by decide)] at outputEq
  have recovered := congrArg
    (fun output => recoverFirstWord
      (firstRoundPrefix state left 12)[0]
      (firstRoundPrefix state left 12)[1]
      (firstRoundPrefix state left 12)[2]
      (firstRoundPrefix state left 12)[3]
      output (Cryptopals.MD4.shift 0 12)) outputEq
  rw [recover_first_word _ _ _ _ _ _
    (md4_step_rotation_valid ⟨0, by decide⟩ ⟨12, by decide⟩),
    recover_first_word _ _ _ _ _ _
    (md4_step_rotation_valid ⟨0, by decide⟩ ⟨12, by decide⟩)] at recovered
  exact recovered

end Cryptopals.MD4B5Boundary55
