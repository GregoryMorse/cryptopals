import JouxConcrete52F
import JouxConcrete52G

namespace Cryptopals.JouxConcrete

theorem messages_distinct : leftBlocks ≠ rightBlocks := by decide +kernel
theorem combined_collision :
    leftBlocks ≠ rightBlocks ∧
    digest1 leftBlocks = digest1 rightBlocks ∧
    digest2 leftBlocks = digest2 rightBlocks := by
  exact ⟨messages_distinct, f_left_digest.trans f_right_digest.symm,
    g_left_digest.trans g_right_digest.symm⟩

end Cryptopals.JouxConcrete
