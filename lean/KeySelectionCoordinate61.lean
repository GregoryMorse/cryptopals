import KeySelectionCases61
import DuplicateSignatureECDSA

set_option autoImplicit false
set_option Elab.async false

namespace Cryptopals.KeySelectionCoordinate61

open KeySelectionGeometry61 KeySelectionChoice61

/-- An even coordinate map makes the algebraic point negation in the zero
    coefficient case observationally identical. The selector still receives
    only the original public data and computes its first acceptable index. -/
theorem finite_choice_preserves_coordinate
    (q : Nat) [Fact q.Prime] (large : 4 < q)
    {G : Type} [AddCommGroup G] [Module (ZMod q) G] [DecidableEq G]
    {X : Type} (coordinate : G → X)
    (coordinateNeg : ∀ value, coordinate (-value) = coordinate value)
    (h r s : ZMod q) (originalBase originalPublic : G)
    (rNonzero : r ≠ 0) (sNonzero : s ≠ 0)
    (pointNonzero :
      DuplicateSignatureECDSA.verificationPoint h r s
        originalBase originalPublic ≠ 0)
    (differentPublic : -originalPublic ≠ originalPublic) :
    let u : ZMod q := h * s⁻¹
    let v : ZMod q := r * s⁻¹
    let oldPoint := DuplicateSignatureECDSA.verificationPoint h r s
      originalBase originalPublic
    let target := KeySelectionCases61.verificationPoint q u oldPoint
    ∃ index,
      choose q u v target originalBase originalPublic = some index ∧
      index < 4 ∧
      Good u v target originalBase originalPublic
        ((index + 1 : Nat) : ZMod q) ∧
      coordinate (DuplicateSignatureECDSA.verificationPoint h r s
        (selectedBase u v target ((index + 1 : Nat) : ZMod q))
        (selectedPublic u v target ((index + 1 : Nat) : ZMod q))) =
        coordinate oldPoint := by
  let u : ZMod q := h * s⁻¹
  let v : ZMod q := r * s⁻¹
  let oldPoint := DuplicateSignatureECDSA.verificationPoint h r s
    originalBase originalPublic
  let target := KeySelectionCases61.verificationPoint q u oldPoint
  have vNonzero : v ≠ 0 := by
    dsimp [v]
    exact mul_ne_zero rNonzero (inv_ne_zero sNonzero)
  have originalEquation :
      oldPoint = u • originalBase + v • originalPublic := rfl
  obtain ⟨index, found, bound, good, selectedEquation⟩ :=
    KeySelectionCases61.choose_complete_both_cases q large u v oldPoint
      originalBase originalPublic vNonzero pointNonzero
      originalEquation differentPublic
  have targetCoordinate : coordinate target = coordinate oldPoint := by
    by_cases zero : u = 0
    · simpa [target, KeySelectionCases61.verificationPoint, zero] using
        coordinateNeg oldPoint
    · simp [target, KeySelectionCases61.verificationPoint, zero]
  have sameCoordinate :
      coordinate (DuplicateSignatureECDSA.verificationPoint h r s
        (selectedBase u v target ((index + 1 : Nat) : ZMod q))
        (selectedPublic u v target ((index + 1 : Nat) : ZMod q))) =
        coordinate oldPoint := by
    change coordinate
      (u • selectedBase u v target ((index + 1 : Nat) : ZMod q) +
       v • selectedPublic u v target ((index + 1 : Nat) : ZMod q)) =
      coordinate oldPoint
    rw [selectedEquation]
    exact targetCoordinate
  exact ⟨index, found, bound, good, sameCoordinate⟩

end Cryptopals.KeySelectionCoordinate61
