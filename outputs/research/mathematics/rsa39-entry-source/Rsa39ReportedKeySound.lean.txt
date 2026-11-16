import Rsa39FalsePrimeUnion
import Rsa39PairReadyTrace
import Rsa39MillerRabinHost
import Rsa39SourceLoops

/-!
A source-reported RSA pair is mathematically sound unless one reported
candidate is composite. This theorem covers the actual pair-width and
e=3 screen, all-residue RSA round trip, and arbitrary observation steps.
-/

namespace Cryptopals.Rsa39ReportedKeySound

open Cryptopals.Rsa39FalsePrimeUnion
open Cryptopals.Rsa39ReportedPassingSlots
open Cryptopals.Rsa39PairReadyTrace
open Cryptopals.Rsa39KeyWitnessLog
open Cryptopals.Rsa39KeyController
open Cryptopals.Rsa39CandidateController
open Cryptopals.Rsa39ObservedAbort
open Cryptopals.Rsa39MillerRabinSource
open Cryptopals.Rsa39SourceLoops
open Cryptopals.Rsa39FreshOffset
open Cryptopals.Rsa39WitnessTable
open MeasureTheory ProbabilityTheory

def SourceKeySound (firstWord secondWord : Nat) : Prop :=
  let p := candidateWord firstWord
  let q := candidateWord secondWord
  Nat.Prime p ∧ Nat.Prime q ∧ p ≠ q ∧
    2^2047 ≤ p * q ∧ p * q < 2^2048 ∧
    Nat.gcd ((p - 1) * (q - 1)) 3 = 1 ∧
    ∀ message < p * q,
      Cryptopals.ModularArithmetic.powMod
        (Cryptopals.ModularArithmetic.powMod message 3 (p * q))
        (Cryptopals.RSA.inverse 3 ((p - 1) * (q - 1))).toNat
        (p * q) = message

theorem source_key_sound_of_primes_and_screens
    (firstWord secondWord : Nat)
    (hFirst : Nat.Prime (candidateWord firstWord))
    (hSecond : Nat.Prime (candidateWord secondWord))
    (hFirstScreen : candidateScreen (candidateWord firstWord) = true)
    (hSecondScreen : candidateScreen (candidateWord secondWord) = true)
    (hReady : pairReady firstWord secondWord = true) :
    SourceKeySound firstWord secondWord := by
  let p := candidateWord firstWord
  let q := candidateWord secondWord
  have hPair := (pairReady_true_iff firstWord secondWord).mp hReady
  have hUpperP := (candidateWord_range firstWord).2
  have hUpperQ := (candidateWord_range secondWord).2
  have hPositiveQ : 0 < q := by
    have hLower := (candidateWord_range secondWord).1
    dsimp only [q]
    omega
  have hUpper : p * q < 2^2048 := by
    have hPower : 2^1024 * 2^1024 = 2^2048 := by
      rw [← pow_add]
    calc
      p * q < 2^1024 * q :=
        Nat.mul_lt_mul_of_pos_right hUpperP hPositiveQ
      _ < 2^1024 * 2^1024 :=
        Nat.mul_lt_mul_of_pos_left hUpperQ (by positivity)
      _ = 2^2048 := hPower
  have hGcdP : Nat.gcd (p - 1) 3 = 1 := by
    have hScreen := hFirstScreen
    simp only [candidateScreen,
      Bool.and_eq_true_eq_eq_true_and_eq_true,
      decide_eq_true_eq] at hScreen
    exact hScreen.1
  have hGcdQ : Nat.gcd (q - 1) 3 = 1 := by
    have hScreen := hSecondScreen
    simp only [candidateScreen,
      Bool.and_eq_true_eq_eq_true_and_eq_true,
      decide_eq_true_eq] at hScreen
    exact hScreen.1
  have hGcd : Nat.gcd ((p - 1) * (q - 1)) 3 = 1 :=
    (Nat.coprime_mul_iff_left).mpr ⟨hGcdP, hGcdQ⟩
  have hRoundtrip : ∀ message < p * q,
      Cryptopals.ModularArithmetic.powMod
        (Cryptopals.ModularArithmetic.powMod message 3 (p * q))
        (Cryptopals.RSA.inverse 3 ((p - 1) * (q - 1))).toNat
        (p * q) = message := by
    intro message hInside
    apply Cryptopals.RSA.computed_rsa_roundtrip p q 3 message
      hFirst hSecond hPair.1 hInside
    simpa only [Nat.gcd_comm] using hGcd
  exact ⟨hFirst, hSecond, hPair.1, hPair.2, hUpper,
    hGcd, hRoundtrip⟩

theorem reported_key_sound_or_false_prime
    {Ω : Type*} (bytes : Nat → Ω → Fin 256) (ω : Ω)
    (final firstWord secondWord : Nat)
    (hFound : keyPhaseAt witnessPass
      (runStateAt witnessPass
        (fun index => bytes index ω) final).answers =
          .found firstWord secondWord) :
    SourceKeySound firstWord secondWord ∨
      FalsePrimeReport bytes final ω := by
  by_cases hFirst : Nat.Prime (candidateWord firstWord)
  · by_cases hSecond : Nat.Prime (candidateWord secondWord)
    · let answers := (runStateAt witnessPass
        (fun index => bytes index ω) final).answers
      obtain ⟨firstValues, secondValues, _, hFirstComplete,
        hSecondComplete⟩ := found_key_has_two_eighty_witness_logs
          answers firstWord secondWord hFound
      have hReady := found_key_pairReady answers firstWord
        secondWord hFound
      exact Or.inl (source_key_sound_of_primes_and_screens
        firstWord secondWord hFirst hSecond hFirstComplete.2.2
        hSecondComplete.2.2 hReady)
    · exact Or.inr ⟨firstWord, secondWord, hFound, Or.inr hSecond⟩
  · exact Or.inr ⟨firstWord, secondWord, hFound, Or.inl hFirst⟩

def EverUnsoundReportedKey {Ω : Type*}
    (bytes : Nat → Ω → Fin 256) (ω : Ω) : Prop :=
  ∃ final firstWord secondWord : Nat,
    keyPhaseAt witnessPass
      (runStateAt witnessPass
        (fun index => bytes index ω) final).answers =
          .found firstWord secondWord ∧
    ¬SourceKeySound firstWord secondWord

theorem unsound_report_covered
    {Ω : Type*} (bytes : Nat → Ω → Fin 256) :
    {ω | EverUnsoundReportedKey bytes ω} ⊆
      {ω | EverFalsePrimeReport bytes ω} := by
  intro ω hUnsound
  obtain ⟨final, firstWord, secondWord, hFound, hUnsound⟩ := hUnsound
  rcases reported_key_sound_or_false_prime bytes ω final
      firstWord secondWord hFound with hSound | hFalse
  · exact False.elim (hUnsound hSound)
  · exact ⟨final, hFalse⟩

/-- Any reported RSA pair lacking the proved prime, width, e=3 and
all-residue round-trip postconditions is charged to the false-prime event.
Sampler aborts cannot produce a reported pair and are budgeted separately. -/
theorem unsound_report_probability
    {Ω : Type*} [MeasurableSpace Ω]
    (P : Measure Ω) [IsProbabilityMeasure P]
    (bytes : Nat → Ω → Fin 256)
    (hIndependent : iIndepFun bytes P)
    (hMeasurable : ∀ index, Measurable (bytes index))
    (hUniform : ∀ index,
      HasLaw (bytes index) (uniformOn (Set.univ : Set (Fin 256))) P)
    (hQuarter : ∀ word : Nat,
      ¬Nat.Prime (candidateWord word) →
        4 * (passingSamples (candidateWord word)).card ≤
          candidateWord word - 3) :
    P.real {ω | EverUnsoundReportedKey bytes ω} ≤
      (1 : ℝ) / 2^134 := by
  exact (measureReal_mono (unsound_report_covered bytes)).trans
    (false_prime_report_probability P bytes hIndependent
      hMeasurable hUniform hQuarter)

end Cryptopals.Rsa39ReportedKeySound
