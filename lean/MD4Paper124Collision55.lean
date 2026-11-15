import MD4WangCollision55
import MD4Paper124Path55
import MD4Paper124ThirdRound55

set_option autoImplicit false
set_option Elab.async false
set_option maxHeartbeats 5000000
set_option maxRecDepth 4096

/-! Weaker corrected-paper path. Public word algebra is reused from
MD4WangCollision55; only path-dependent results and private support are rechecked.
Generated candidates require source/name acceptance. -/
namespace Cryptopals.MD4Paper124Collision55


open Cryptopals.MD4WangCollision55

abbrev WordBlock := @Cryptopals.MD4WangCollision55.WordBlock

theorem full_path_implies_digest_collision (block : WordBlock)
    (path : Cryptopals.MD4Paper124Path55.conditions.all
      (Cryptopals.MD4Path55.holds block) = true) :
    Cryptopals.MD4.digest (Cryptopals.MD4Collision.message block.toList) =
      Cryptopals.MD4.digest (Cryptopals.MD4Collision.message
        (Cryptopals.MD4Collision.applyWangDifferential block.toList)) := by
  apply Cryptopals.MD4DifferentialSuffix55.equal_after_step_40_implies_digest
  exact Cryptopals.MD4Paper124ThirdRound55.full_path_equal_after_a11 block path


theorem corrected_paper_collision (block : WordBlock)
    (path : Cryptopals.MD4Paper124Path55.conditions.all
      (Cryptopals.MD4Path55.holds block) = true) :
    Cryptopals.MD4Collision.message block.toList ≠
      Cryptopals.MD4Collision.message (Cryptopals.MD4Collision.applyWangDifferential block.toList) ∧
    Cryptopals.MD4.digest (Cryptopals.MD4Collision.message block.toList) =
      Cryptopals.MD4.digest (Cryptopals.MD4Collision.message
        (Cryptopals.MD4Collision.applyWangDifferential block.toList)) :=
  ⟨Cryptopals.MD4WangCollision55.wang_messages_distinct block,
    full_path_implies_digest_collision block path⟩

end Cryptopals.MD4Paper124Collision55
