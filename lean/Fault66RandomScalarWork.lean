import Fault66FullWidthSourceCallBudget
import Fault66SHA256Work
import Fault66CurveAdditionWork
import Fault66FinalPointWork
import Fault66AdaptiveHazardBudget
import AffineMembershipWork
import Mathlib.Tactic

set_option autoImplicit false
set_option Elab.async false

/-! An all-terminal-path arithmetic price for the adopted bounded random-
scalar candidate route. A sampler request includes up to 256 raw 125-bit
words. An accepted candidate additionally incurs a full 125-bit base-point
scalar multiplication, rather than the single addition charged by the old
incremental generator route. OS random-byte implementation cost and host
runtime allocation/dispatch remain outside this bit-position model. -/
namespace Cryptopals.Fault66RandomScalarWork

open Cryptopals.Fault66FullWidthSourceCallBudget
open Cryptopals.Fault66SHA256Work
open Cryptopals.Fault66FinalPointWork

private abbrev Point :=
  (Cryptopals.AffinePointArithmetic.curve
    ((-95051 : Int) : ZMod Cryptopals.Fault66CurveAdditionWork.field)
    (11279326 : ZMod Cryptopals.Fault66CurveAdditionWork.field)).Point

private abbrev cap : Nat := Cryptopals.Fault66AdaptiveHazardBudget.allocatedTrials
private abbrev addPrice : Nat := Cryptopals.AffineArithmeticWork.additionBudget 128
private abbrev membershipPrice : Nat :=
  Cryptopals.AffineMembershipWork.membershipBudget 128
private abbrev scalarPrice : Nat :=
  Cryptopals.AffineScalarWork.naturalBudget 128 125

/-- Per request: 256 raw-word reads, masks, comparisons and possible
acceptance, plus the stage-loop control. Each primitive is charged in the
stated bit-position convention; this does not price the OS RNG interior. -/
def samplerAndControlPrice : Nat :=
  256 * (128 + 125 + 125 + 1000) + 10000

def allPathWork (requests inspected : Nat) (prefixes : List Nat)
    (base : Point) (secret candidate0 candidate1 : Nat) : Nat :=
  requests * samplerAndControlPrice +
  inspected * (scalarPrice + 2 * membershipPrice) +
  scanHashes 125 prefixes * twoBlockHashPrice +
  scanAdds 125 prefixes * (addPrice + 3 * membershipPrice) +
  setupAndFinalCost base secret candidate0 candidate1 +
  4 * membershipPrice

def allPathBudget : Nat :=
  cap * (samplerAndControlPrice + scalarPrice + 2 * membershipPrice) +
  887387166268655200 +
  33151777828 * (addPrice + 3 * membershipPrice) +
  setupAndFinalBudget + 4 * membershipPrice

theorem stage_request_count_le_cap (stageRequests : Fin 123 → Nat)
    (each : ∀ stage, stageRequests stage ≤
      Cryptopals.Fault66RebudgetedFullWidth.attemptsPerStage) :
    (∑ stage, stageRequests stage) ≤ cap := by
  calc
    (∑ stage, stageRequests stage) ≤
        ∑ _stage : Fin 123,
          Cryptopals.Fault66RebudgetedFullWidth.attemptsPerStage := by
      apply Finset.sum_le_sum
      intro stage _
      exact each stage
    _ = cap := by
      simp [cap, Cryptopals.Fault66AdaptiveHazardBudget.allocatedTrials]

theorem sampled_all_terminal_paths_bounded
    (requests inspected : Nat) (prefixes : List Nat)
    (base : Point) (secret candidate0 candidate1 : Nat)
    (requestCap : requests ≤ cap)
    (acceptedCap : inspected ≤ requests)
    (candidateCount : prefixes.length ≤ inspected)
    (valid : ∀ known ∈ prefixes, 1 ≤ known ∧ known + 2 ≤ 125)
    (secretSize : secret.size ≤ 125)
    (candidate0Size : candidate0.size ≤ 125)
    (candidate1Size : candidate1.size ≤ 125) :
    allPathWork requests inspected prefixes base secret candidate0 candidate1 ≤
      allPathBudget := by
  have oldCap : cap ≤ 2 ^ 26 - 2 := by decide
  have prefixCap : prefixes.length ≤ 2 ^ 26 - 2 :=
    (candidateCount.trans acceptedCap).trans (requestCap.trans oldCap)
  have hashCost := full_width_scan_hash_bit_work prefixes valid prefixCap
  have adds := (full_width_scan_calls prefixes valid prefixCap).2
  have addCost := Nat.mul_le_mul_right
    (addPrice + 3 * membershipPrice) adds
  have sampleCost := Nat.mul_le_mul_right samplerAndControlPrice requestCap
  have scaleCost := Nat.mul_le_mul_right
    (scalarPrice + 2 * membershipPrice)
      (acceptedCap.trans requestCap)
  have finalCost := setup_and_final_cost_le base secret candidate0 candidate1
    secretSize candidate0Size candidate1Size
  have priceSplit :
      cap * (samplerAndControlPrice + scalarPrice + 2 * membershipPrice) =
        cap * samplerAndControlPrice +
          cap * (scalarPrice + 2 * membershipPrice) := by ring
  unfold allPathWork allPathBudget
  rw [priceSplit]
  omega

theorem all_path_budget_exact :
    allPathBudget = 6803420073274370555 := by decide

theorem all_path_budget_below_2pow63 : allPathBudget < 2 ^ 63 := by
  rw [all_path_budget_exact]
  decide

end Cryptopals.Fault66RandomScalarWork
