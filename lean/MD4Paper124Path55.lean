import MD4PaperTable55
import MD4Path55Paper

set_option autoImplicit false
set_option Elab.async false

namespace Cryptopals.MD4Paper124Path55

open MD4Path55

deriving instance DecidableEq for BitCondition

/-- Exactly the printed 122 conditions plus Naito's two corrections. -/
abbrev conditions : List BitCondition := MD4PaperTable55.corrected

theorem conditions_count : conditions.length = 124 := MD4PaperTable55.corrected_count

theorem modifier_shields_absent :
    (⟨16, 19, true, 15, 19⟩ : BitCondition) ∉ conditions ∧
      (⟨16, 21, true, 15, 21⟩ : BitCondition) ∉ conditions := by decide

theorem corrected_path_inhabited :
    ∃ block : Vector (BitVec 32) 16, conditions.all (holds block) = true :=
  ⟨MD4Path55Paper.paperBlock, MD4PaperTable55.full_source_implies_corrected _
    MD4Path55Paper.naito_paper_follows_implemented_path⟩

end Cryptopals.MD4Paper124Path55
