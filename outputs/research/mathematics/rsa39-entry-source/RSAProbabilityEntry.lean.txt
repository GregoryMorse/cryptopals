import Rsa39SourceGuarantee
import RSAEntry

set_option autoImplicit false

/-! Add the complete manual message/key/width readout to the existing
bounded source interpreter's wrong-key OR no-key event. The only external
laws are the explicitly supplied source-byte law and published theta bound. -/
namespace Cryptopals.RSAProbabilityEntry
open FixedXor ModularArithmetic
open Rsa39SourceGuarantee Rsa39SourceTotalFailure Rsa39ReportedKeySound
open Rsa39CandidateController Rsa39KeyController Rsa39MillerRabinSource
open Rsa39PrimeBands Rsa39FreshOffset Rsa39SourceLoops Rsa39ObservedAbort
open MeasureTheory ProbabilityTheory

def CorrectReadout (firstWord secondWord : Nat) (data : List Byte) : Prop :=
  let p := candidateWord firstWord
  let q := candidateWord secondWord
  RSAEntry.fromPrimes p q 3 = some (RSAEntry.privateExponent p q 3) ∧
    RSAEntry.decryptBytes p q (RSAEntry.privateExponent p q 3)
      (RSAEntry.encryptBytes (p * q) 3 data) = data

theorem sound_pair_has_full_readout (firstWord secondWord : Nat) (data : List Byte)
    (sound : SourceKeySound firstWord secondWord) (fits : SRP.decodeInteger data < 2^2047) :
    CorrectReadout firstWord secondWord data := by
  rcases sound with ⟨hp, hq, distinct, lower, _, coprime, _⟩
  have inverseAdmission : Nat.gcd 3
      ((candidateWord firstWord - 1) * (candidateWord secondWord - 1)) = 1 := by
    simpa only [Nat.gcd_comm] using coprime
  have inside : SRP.decodeInteger data < candidateWord firstWord * candidateWord secondWord :=
    Nat.lt_of_lt_of_le fits lower
  exact ⟨RSAEntry.from_primes_complete _ _ 3 hp hq distinct inverseAdmission,
    RSAEntry.complete_byte_roundtrip _ _ 3 data hp hq distinct inside inverseAdmission⟩

def wholeFailure {Ω : Type*} (bytes : Nat → Ω → Fin 256) (steps : Nat) (data : List Byte) : Set Ω :=
  {ω | ¬∃ firstWord secondWord,
    keyPhaseAt witnessPass (runStateAt witnessPass (fun index => bytes index ω) steps).answers =
      .found firstWord secondWord ∧ SourceKeySound firstWord secondWord ∧
      CorrectReadout firstWord secondWord data}

theorem whole_failure_eq_wrong_or_no_key {Ω : Type*} (bytes : Nat → Ω → Fin 256)
    (steps : Nat) (data : List Byte) (fits : SRP.decodeInteger data < 2^2047) :
    wholeFailure bytes steps data = {ω | WrongOrNoKey bytes steps ω} := by
  ext ω
  change (¬∃ firstWord secondWord, _ ∧ SourceKeySound firstWord secondWord ∧ CorrectReadout firstWord secondWord data) ↔
    ¬∃ firstWord secondWord, _ ∧ SourceKeySound firstWord secondWord
  constructor
  · intro failed success
    obtain ⟨firstWord, secondWord, found, sound⟩ := success
    exact failed ⟨firstWord, secondWord, found, sound, sound_pair_has_full_readout firstWord secondWord data sound fits⟩
  · intro noKey success
    obtain ⟨firstWord, secondWord, found, sound, _⟩ := success
    exact noKey ⟨firstWord, secondWord, found, sound⟩

theorem whole_39_allocation {Ω : Type*} [MeasurableSpace Ω]
    (P : Measure Ω) [IsProbabilityMeasure P] (bytes : Nat → Ω → Fin 256)
    (independent : iIndepFun bytes P) (measurableBytes : ∀ index, Measurable (bytes index))
    (uniform : ∀ index, HasLaw (bytes index) (uniformOn (Set.univ : Set (Fin 256))) P)
    (publishedTheta : PublishedThetaBound) (steps : Nat) (enough : 2^34 ≤ steps)
    (data : List Byte) (fits : SRP.decodeInteger data < 2^2047) :
    P.real (wholeFailure bytes steps data) ≤
      (1 : ℝ) / 2^134 + (1 / 2^222 + (1 / 2^183 + 1 / 2^160)) ∧
      P.real (wholeFailure bytes steps data) < (1 : ℝ) / 2^128 := by
  rw [whole_failure_eq_wrong_or_no_key bytes steps data fits]
  exact Rsa39SourceGuarantee.wrong_or_no_key_probability P bytes independent measurableBytes
    uniform publishedTheta steps enough

theorem whole_39_engineering {Ω : Type*} [MeasurableSpace Ω]
    (P : Measure Ω) [IsProbabilityMeasure P] (bytes : Nat → Ω → Fin 256)
    (independent : iIndepFun bytes P) (measurableBytes : ∀ index, Measurable (bytes index))
    (uniform : ∀ index, HasLaw (bytes index) (uniformOn (Set.univ : Set (Fin 256))) P)
    (publishedTheta : PublishedThetaBound) (steps : Nat) (enough : 2^34 ≤ steps)
    (data : List Byte) (fits : SRP.decodeInteger data < 2^2047) :
    P.real (wholeFailure bytes steps data) ≤ (1 : ℝ) / 2^128 :=
  le_of_lt (whole_39_allocation P bytes independent measurableBytes uniform publishedTheta steps enough data fits).2

end Cryptopals.RSAProbabilityEntry
