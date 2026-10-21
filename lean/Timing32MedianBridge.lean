import Solution4_32

/-! Deterministic bridge from paired-noise majority counts to the median
separation condition used by the Challenge 32 byte-recovery proof. -/
namespace Cryptopals.NoisyTiming
open Cryptopals.FixedXor Cryptopals.SingleByteXor Cryptopals.HMACTiming

theorem shifted_noise_median_bounds
    (noise : List Int) (ideal : Int)
    (length : noise.length = 1025)
    (fewLower : noise.countP (fun n => decide (n ≤ -2500)) ≤ 512)
    (fewUpper : noise.countP (fun n => decide (2500 ≤ n)) ≤ 512) :
    ideal - 2499 ≤ median (noise.map (fun n => ideal + n)) ∧
      median (noise.map (fun n => ideal + n)) ≤ ideal + 2499 := by
  have belowCount :
      (noise.map (fun n => ideal + n)).countP
        (fun value => decide (value < ideal - 2499)) =
      noise.countP (fun n => decide (n ≤ -2500)) := by
    simp only [List.countP_map]
    apply congrArg (fun f : Int → Bool => noise.countP f)
    funext n
    change decide (ideal + n < ideal - 2499) = decide (n ≤ -2500)
    have heq : (ideal + n < ideal - 2499) = (n ≤ -2500) :=
      propext (by omega)
    simp [heq]
  have aboveCount :
      (noise.map (fun n => ideal + n)).countP
        (fun value => decide (ideal + 2499 < value)) =
      noise.countP (fun n => decide (2500 ≤ n)) := by
    simp only [List.countP_map]
    apply congrArg (fun f : Int → Bool => noise.countP f)
    funext n
    change decide (ideal + 2499 < ideal + n) = decide (2500 ≤ n)
    have heq : (ideal + 2499 < ideal + n) = (2500 ≤ n) :=
      propext (by omega)
    simp [heq]
  apply median_majority_bounds
  · simp [length]
  · simp only [belowCount, List.length_map, length]
    omega
  · simp only [aboveCount, List.length_map, length]
    omega

/-- The host's median scorer succeeds at one byte when every candidate's
1,025 paired-noise samples have fewer than 513 observations in either tail. -/
theorem shifted_noise_byte_recovers
    (noise : Byte → List Int) (ideal : Byte → Int) (correct : Byte)
    (baseline : Int)
    (correctIdeal : baseline + 5000 ≤ ideal correct)
    (wrongIdeal : ∀ candidate, candidate ≠ correct → ideal candidate ≤ baseline)
    (length : ∀ candidate, (noise candidate).length = 1025)
    (fewLower : ∀ candidate,
      (noise candidate).countP (fun n => decide (n ≤ -2500)) ≤ 512)
    (fewUpper : ∀ candidate,
      (noise candidate).countP (fun n => decide (2500 ≤ n)) ≤ 512) :
    best (fun candidate => median ((noise candidate).map
      (fun n => ideal candidate + n))) 0 keys = correct := by
  apply median_certificate_recovers
    (fun candidate => (noise candidate).map (fun n => ideal candidate + n))
    correct 5000 baseline 2499 (by omega)
  · have h := (shifted_noise_median_bounds (noise correct) (ideal correct)
      (length correct) (fewLower correct) (fewUpper correct)).1
    omega
  · intro candidate different
    have h := (shifted_noise_median_bounds (noise candidate) (ideal candidate)
      (length candidate) (fewLower candidate) (fewUpper candidate)).2
    have hw := wrongIdeal candidate different
    omega

/-- For the whole 20-byte pass, median separation implies an accepted tag
within the advertised 10,496,001-query cap. Any earlier verifier acceptance
is already exact by `one_attempt_sound`. -/
theorem shifted_noise_tag_recovers
    (expected : List Byte)
    (noise : List Byte → Byte → List Int)
    (ideal : List Byte → Byte → Int) (baseline : Int)
    (correctIdeal : ∀ known correct suffix,
      expected = known ++ correct :: suffix →
        baseline + 5000 ≤ ideal known correct)
    (wrongIdeal : ∀ known correct suffix,
      expected = known ++ correct :: suffix →
        ∀ candidate, candidate ≠ correct → ideal known candidate ≤ baseline)
    (length : ∀ known candidate, (noise known candidate).length = 1025)
    (fewLower : ∀ known candidate,
      (noise known candidate).countP (fun n => decide (n ≤ -2500)) ≤ 512)
    (fewUpper : ∀ known candidate,
      (noise known candidate).countP (fun n => decide (2500 ≤ n)) ≤ 512) :
    oneAttemptDecision expected
      (fun known candidate => median ((noise known candidate).map
        (fun n => ideal known candidate + n))) = some expected ∧
      cappedQueries 1025 1 20 = 10496001 := by
  apply one_attempt_total_under_gap expected
    (fun known candidate => median ((noise known candidate).map
      (fun n => ideal known candidate + n)))
    baseline 5000 2499 (by omega)
  · intro known correct suffix equation
    have h := (shifted_noise_median_bounds (noise known correct)
      (ideal known correct) (length known correct)
      (fewLower known correct) (fewUpper known correct)).1
    have signal := correctIdeal known correct suffix equation
    omega
  · intro known correct suffix equation candidate different
    have h := (shifted_noise_median_bounds (noise known candidate)
      (ideal known candidate) (length known candidate)
      (fewLower known candidate) (fewUpper known candidate)).2
    have signal := wrongIdeal known correct suffix equation candidate different
    omega

end Cryptopals.NoisyTiming
