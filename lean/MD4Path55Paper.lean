import MD4Path55

set_option autoImplicit false
set_option maxRecDepth 4096
set_option maxHeartbeats 0

namespace Cryptopals.MD4Path55Paper

open Cryptopals.MD4Path55

def paperBlock : Vector (BitVec 32) 16 :=
  Vector.ofFn (fun index => Cryptopals.MD4Collision.naitoLeft.getD index.val 0)

/-- The published Naito collision's left block follows the same 126-bit path. -/
theorem naito_paper_follows_implemented_path :
    allConditions.all (holds paperBlock) = true := by
  decide +kernel

end Cryptopals.MD4Path55Paper
