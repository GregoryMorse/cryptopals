import MD4A6B5Shield55

set_option autoImplicit false

namespace Cryptopals.MD4A6SourceCompletion55

open Cryptopals.MD4ModificationCore

abbrev Word := BitVec 32
abbrev Block := Vector Word 16

/-- The checked a6 source loop is reachable from every starting block after
    the exact prior first-round/a5/d5/c5/b5 source sequence. -/
theorem source_through_a6_checked (block : Block) :
    ∃ beforeB5 beforeA6 final,
      Cryptopals.MD4B5Ordered55.runB5Checked beforeB5 = some beforeA6 ∧
      Cryptopals.MD4A6Ordered55.runA6Checked beforeA6 = some final ∧
      Cryptopals.MD4A6Ordered55.allA6Targets final := by
  obtain ⟨beforeB5, beforeA6, ranB5, shields⟩ :=
    Cryptopals.MD4A6B5Shield55.source_through_b5_a6_shields block
  obtain ⟨final, ranA6, targets, _⟩ :=
    Cryptopals.MD4A6Ordered55.ready_run_a6 beforeA6 shields
  exact ⟨beforeB5, beforeA6, final, ranB5, ranA6, targets⟩

end Cryptopals.MD4A6SourceCompletion55
