import MD4Path55First
import MD4Path55Later

set_option autoImplicit false
set_option maxRecDepth 2048

namespace Cryptopals.MD4Path55

/-- The 126 bit conditions implemented by the collision constructor's path check. -/
def allConditions : List BitCondition :=
  firstConditions0 ++ firstConditions1 ++ firstConditions2 ++ firstConditions3 ++
  firstConditions4 ++ firstConditions5 ++ firstConditions6 ++
  laterConditions0 ++ laterConditions1

theorem implemented_path_has_126_conditions : allConditions.length = 126 := by decide

theorem generated_collision_satisfies_implemented_path :
    allConditions.all (holds generatedBlock) = true := by
  simp [allConditions, List.all_append, generated_first_chunk0,
    generated_first_chunk1, generated_first_chunk2, generated_first_chunk3,
    generated_first_chunk4, generated_first_chunk5, generated_first_chunk6,
    generated_later_chunk0, generated_later_chunk1]

end Cryptopals.MD4Path55
