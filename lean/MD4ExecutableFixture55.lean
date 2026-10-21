import MD4ExecutableSource55
import MD4NaitoSourceFixture55
import MD4WangExecutableSuccess55

set_option autoImplicit false

namespace Cryptopals.MD4ExecutableFixture55

/-- The executable source program reaches the exact prepared block observed
    by both host implementations on the one-bit paper-input variant. -/
theorem source_program_fixture_exact :
    Cryptopals.MD4ExecutableSource55.sourceProgram
        Cryptopals.MD4NaitoSourceFixture55.source =
      some Cryptopals.MD4NaitoFallback55.prepared := by
  exact Cryptopals.MD4ExecutableSource55.source_program_of_stages
    Cryptopals.MD4NaitoSourceFixture55.source
    Cryptopals.MD4NaitoSourceFixture55.afterC5
    Cryptopals.MD4NaitoSourceFixture55.afterB5
    Cryptopals.MD4NaitoSourceFixture55.afterA6
    Cryptopals.MD4NaitoSourceFixture55.afterD6
    Cryptopals.MD4NaitoFallback55.prepared
    Cryptopals.MD4NaitoFallback55.prepared
    Cryptopals.MD4NaitoSourceFixture55.source_c5_stages_exact
    Cryptopals.MD4NaitoSourceFixture55.fixture_b5_exact
    Cryptopals.MD4NaitoSourceFixture55.fixture_a6_exact
    Cryptopals.MD4NaitoSourceFixture55.fixture_d6_exact
    Cryptopals.MD4NaitoSourceFixture55.fixture_c6_low_exact
    Cryptopals.MD4NaitoSourceFixture55.fixture_c6_high_exact

theorem source_program_fixture_finds_collision :
    Cryptopals.MD4NaitoSearch55.checkedSelection
        Cryptopals.MD4NaitoFallback55.prepared =
      some (7, Cryptopals.MD4NaitoFallback55.expected) ∧
    Cryptopals.MD4NaitoSearch55.acceptedPair
      Cryptopals.MD4NaitoFallback55.expected := by
  have checked := Cryptopals.MD4NaitoFallback55.fallback_checked_selection
  have selected : Cryptopals.MD4NaitoSearch55.selectCandidate
      Cryptopals.MD4NaitoFallback55.prepared =
        some (7, Cryptopals.MD4NaitoFallback55.expected) := by
    rw [← Cryptopals.MD4WangExecutableSuccess55.source_program_checked_eq_selected
      _ _ source_program_fixture_exact]
    exact checked
  have valid := Cryptopals.MD4WangExecutableSuccess55.source_program_selected_is_collision
    Cryptopals.MD4NaitoSourceFixture55.source
    Cryptopals.MD4NaitoFallback55.prepared 7
    Cryptopals.MD4NaitoFallback55.expected
    source_program_fixture_exact selected
  exact ⟨checked, valid⟩

end Cryptopals.MD4ExecutableFixture55
