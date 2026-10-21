import MD4D6A6Shield55

set_option autoImplicit false

namespace Cryptopals.MD4D6SourceCompletion55

open Cryptopals.MD4ModificationCore

abbrev Word := BitVec 32
abbrev Block := Vector Word 16

/-- The exact first-round/a5/d5/c5/b5/a6 source route reaches the checked
    d6 branch. Its accepted output meets d6 bit 28 and keeps all three a6
    targets, for every initial message block. -/
theorem source_through_d6_checked (block : Block) :
    ∃ beforeB5 beforeA6 beforeD6 final,
      Cryptopals.MD4B5Ordered55.runB5Checked beforeB5 = some beforeA6 ∧
      Cryptopals.MD4A6Ordered55.runA6Checked beforeA6 = some beforeD6 ∧
      Cryptopals.MD4D6Ordered55.correctD6Checked beforeD6 = some final ∧
      Cryptopals.MD4D6Ordered55.d6Bit28Met final ∧
      Cryptopals.MD4A6Ordered55.allA6Targets final := by
  obtain ⟨beforeB5, beforeA6, ranB5, a6Shields, d6Shield⟩ :=
    Cryptopals.MD4D6B5Shield55.source_through_b5_a6_d6_shields block
  obtain ⟨beforeD6, ranA6, a6Targets, _⟩ :=
    Cryptopals.MD4A6Ordered55.ready_run_a6 beforeA6 a6Shields
  have stillShield : Cryptopals.MD4D6Ordered55.b2Shield beforeD6 := by
    unfold Cryptopals.MD4D6Ordered55.b2Shield at d6Shield ⊢
    have sameB2 : (firstRoundPrefix Cryptopals.MD4.initial beforeD6 8)[1] =
        (firstRoundPrefix Cryptopals.MD4.initial beforeA6 8)[1] :=
      Cryptopals.MD4D6A6Shield55.run_a6_preserves_b2
        beforeA6 beforeD6 ranA6
    rw [sameB2]
    exact d6Shield
  obtain ⟨final, ranD6, d6Target, a6Still⟩ :=
    Cryptopals.MD4D6Ordered55.ready_run_d6 beforeD6
      stillShield a6Targets
  exact ⟨beforeB5, beforeA6, beforeD6, final,
    ranB5, ranA6, ranD6, d6Target, a6Still⟩

end Cryptopals.MD4D6SourceCompletion55
