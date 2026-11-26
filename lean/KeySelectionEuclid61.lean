import KeySelectionCases61
import AffineManualInverse

set_option autoImplicit false
set_option Elab.async false

namespace Cryptopals.KeySelectionEuclid61

open KeySelectionGeometry61 KeySelectionChoice61

variable (q : Nat) [Fact q.Prime]
variable {G : Type} [AddCommGroup G] [Module (ZMod q) G]

/-- Compute the selected base through the checked extended-Euclid inverse. -/
def manualSelectedBase (u v chosen : ZMod q) (point : G) : Option G :=
  (AffineManualInverse.inverse q (coefficient u v chosen)).map
    (fun reciprocal => reciprocal • point)

def manualSelectedPublic (u v chosen : ZMod q) (point : G) : Option G :=
  (manualSelectedBase q u v chosen point).map (fun base => chosen • base)

theorem manual_selected_base_some (u v chosen : ZMod q) (point : G)
    (valid : coefficient u v chosen ≠ 0) :
    manualSelectedBase q u v chosen point =
      some (selectedBase u v point chosen) := by
  simp [manualSelectedBase, AffineManualInverse.inverse_nonzero q _ valid,
    selectedBase]

theorem manual_base_rejects_zero (u v chosen : ZMod q) (point : G)
    (zero : coefficient u v chosen = 0) :
    manualSelectedBase q u v chosen point = none := by
  simp [manualSelectedBase, zero, AffineManualInverse.inverse_zero]

theorem manual_base_none_iff (u v chosen : ZMod q) (point : G) :
    manualSelectedBase q u v chosen point = none ↔
      coefficient u v chosen = 0 := by
  constructor
  · intro absent
    by_contra valid
    rw [manual_selected_base_some q u v chosen point valid] at absent
    cases absent
  · exact manual_base_rejects_zero q u v chosen point

theorem manual_selected_public_some (u v chosen : ZMod q) (point : G)
    (valid : coefficient u v chosen ≠ 0) :
    manualSelectedPublic q u v chosen point =
      some (selectedPublic u v point chosen) := by
  simp [manualSelectedPublic, manual_selected_base_some q u v chosen point valid,
    selectedPublic]

/-- Every successful branch of the complete selector is realized by the
manual Euclid inverse; a zero denominator is rejected exactly. -/
theorem four_choice_manual_inverse_complete
    [DecidableEq G]
    (large : 4 < q)
    (u v : ZMod q) (point originalBase originalPublic : G)
    (vNonzero : v ≠ 0) (pointNonzero : point ≠ 0)
    (originalEquation : point = u • originalBase + v • originalPublic)
    (differentPublic : -originalPublic ≠ originalPublic) :
    let target := KeySelectionCases61.verificationPoint q u point
    ∃ index,
      let chosen : ZMod q := ((index + 1 : Nat) : ZMod q)
      KeySelectionChoice61.choose q u v target originalBase originalPublic = some index ∧
      index < 4 ∧
      Good u v target originalBase originalPublic chosen ∧
      manualSelectedBase q u v chosen target =
        some (selectedBase u v target chosen) ∧
      manualSelectedPublic q u v chosen target =
        some (selectedPublic u v target chosen) ∧
      u • selectedBase u v target chosen +
        v • selectedPublic u v target chosen = target := by
  let target := KeySelectionCases61.verificationPoint q u point
  obtain ⟨index, found, bound, good, equation⟩ :=
    KeySelectionCases61.choose_complete_both_cases q large u v point
      originalBase originalPublic vNonzero pointNonzero
      originalEquation differentPublic
  let chosen : ZMod q := ((index + 1 : Nat) : ZMod q)
  exact ⟨index, found, bound, good,
    manual_selected_base_some q u v chosen target good.2.1,
    manual_selected_public_some q u v chosen target good.2.1,
    equation⟩

end Cryptopals.KeySelectionEuclid61
