import Fault66GeneratorCandidates
import Fault66RebudgetedFullWidth
import Mathlib.Tactic

set_option autoImplicit false
set_option Elab.async false

/-! The exact 123-stage conditional search allocation fits wholly inside
the certified prime-order generator stream. This closes candidate supply
for that mathematical route, while the independent-output hazard remains
an explicit premise rather than a property of deterministic SHA-256. -/
namespace Cryptopals.Fault66GeneratorBudgetBridge

open Cryptopals.Fault66GeneratorCandidates
open Cryptopals.ConcreteCurve

theorem allocated_candidate_count :
    123 * Cryptopals.Fault66RebudgetedFullWidth.attemptsPerStage =
      52899840 := by decide

theorem allocation_fits_generator_range :
    123 * Cryptopals.Fault66RebudgetedFullWidth.attemptsPerStage ≤
      2 ^ 26 - 2 := by decide

theorem every_allocated_candidate_has_prime_order (index : Nat)
    (within : index <
      123 * Cryptopals.Fault66RebudgetedFullWidth.attemptsPerStage) :
    candidate index ≠ 0 ∧
    addOrderOf (candidate index) = challenge60Order := by
  apply full_width_candidate_admission
  have cap := allocation_fits_generator_range
  omega

theorem allocated_candidates_distinct (first second : Nat)
    (hf : first <
      123 * Cryptopals.Fault66RebudgetedFullWidth.attemptsPerStage)
    (hs : second <
      123 * Cryptopals.Fault66RebudgetedFullWidth.attemptsPerStage)
    (same : candidate first = candidate second) :
    first = second := by
  have cap := allocation_fits_generator_range
  have orderBound := range_fits_order
  apply candidates_distinct first second
  · omega
  · omega
  · exact same

end Cryptopals.Fault66GeneratorBudgetBridge
