import PaddingBlindingSelect48
import PaddingAdaptiveResumeJoin129

set_option autoImplicit false
set_option maxRecDepth 2048

namespace Cryptopals.PaddingSelectedFiber48
open Cryptopals.PaddingBlindingSelect48
open Cryptopals.PaddingUnitPermutation48
open Cryptopals.PaddingAdaptiveResumeJoin129
open Cryptopals.PaddingSampledResume129

abbrev FactorWords (modulus draws : Nat) := Fin draws → Fin modulus

noncomputable def selectedControllerBad (message blocks modulus space fuel draws : Nat)
    (oracle : Fin modulus → Int → Bool)
    (words : FactorWords modulus draws) : Finset (SourceWords129 modulus space) := by
  classical
  match firstGoodIndex message (4 * blocks) modulus draws words with
  | none => exact ∅
  | some index =>
      let target := multiplyResidue message modulus (words index)
      exact hybridFailure129 (target.val : Int) ((4 * blocks : Nat) : Int)
        (oracle target) modulus space fuel

/-- The controller allocation holds for every successful raw factor tuple,
    even though the controller event depends on its first successful factor. -/
theorem selected_controller_bad_count_129
    (message blocks modulus space fuel draws : Nat)
    (blocksPositive : 0 < blocks)
    (wide : 6 * (4 * blocks) ≤ modulus)
    (byteWidth : modulus < 65536 * (4 * blocks))
    (within : modulus ≤ space) (half : space ≤ 2 * modulus)
    (inverse : Fin modulus → Int)
    (inverseLaw : ∀ target, UnitPrefix (4 * blocks) modulus target →
      ((target.val : Int) * inverse target) % (modulus : Int) = 1)
    (oracle : Fin modulus → Int → Bool)
    (honest : ∀ target, UnitPrefix (4 * blocks) modulus target →
      ∀ multiplier, oracle target multiplier = true ↔
        PaddingIntervals.PrefixAccepted ((target.val : Int) * multiplier)
          (modulus : Int) ((4 * blocks : Nat) : Int))
    (words : FactorWords modulus draws)
    (good : words ∉ badBlindingWords message (4 * blocks) modulus draws) :
    (selectedControllerBad message blocks modulus space fuel draws oracle words).card *
        2 ^ 129 ≤ Fintype.card (SourceWords129 modulus space) := by
  obtain ⟨index, selected⟩ := first_good_index_exists_of_not_bad
    message (4 * blocks) modulus draws words good
  let target := multiplyResidue message modulus (words index)
  have accepted : UnitPrefix (4 * blocks) modulus target :=
    first_good_index_sound message (4 * blocks) modulus draws words index selected
  have initial : 2 * ((4 * blocks : Nat) : Int) ≤ (target.val : Int) ∧
      (target.val : Int) < 3 * ((4 * blocks : Nat) : Int) := by
    constructor
    · exact_mod_cast accepted.1
    · exact_mod_cast accepted.2.1
  have bound := hybrid_failure_count_129
    (target.val : Int) (inverse target) ((4 * blocks : Nat) : Int)
    modulus space fuel (by omega) (by omega) (by exact_mod_cast wide)
    (by exact_mod_cast byteWidth) initial (inverseLaw target accepted)
    within half (oracle target) (honest target accepted)
  simpa only [selectedControllerBad, selected, SourceWords129,
    Fintype.card_fun, Fintype.card_fin] using bound

end Cryptopals.PaddingSelectedFiber48
