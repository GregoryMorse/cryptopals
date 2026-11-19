import CurveFieldSequentialLaw
import CurveEntryCompositeSoundness

set_option autoImplicit false
set_option Elab.async false

/-! Transport the tested large-field predicate's total error event,
including exhaustion, to uniformly chosen sequential byte words. -/
namespace Cryptopals.CurveFieldSequentialProbability

open CurveEntryCompositeSoundness (classificationFailures)
open CurveEntryRawOrderProbability (Draws)
open CurveFieldSequentialLaw (RawStream rawRelayout rawTrace summarize)

def classifyStream (n rounds cap : Nat) (words : RawStream (n - 3) rounds cap) : Option Bool :=
  if (SEAEntryScreenWork.scan true n SEAEntryScreenWork.small).found then some false
  else (summarize n (rawTrace (n - 3) rounds cap words)).1

theorem classify_stream_value (csharp : Bool) (n rounds cap : Nat) (bytes : Draws n rounds cap)
    (large : 2 ^ 64 ≤ n) (positive : 0 < rounds) :
    classifyStream n rounds cap (rawRelayout (n - 3) rounds cap bytes) =
      (SEAEntryPrimalityWork.compute csharp n rounds cap (SEAEntryByteLaw.sourceTable bytes)).value := by
  rw [classifyStream, CurveEntryCompositeSoundness.large_field_value csharp n rounds cap _ large positive]
  exact congrArg (fun result =>
    if (SEAEntryScreenWork.scan true n SEAEntryScreenWork.small).found then some false else result)
    (congrArg Prod.fst (CurveFieldSequentialLaw.sampled_stream_report csharp n rounds cap bytes (by omega))).symm

noncomputable def streamFailures (n rounds cap : Nat) : Finset (RawStream (n - 3) rounds cap) := by
  classical
  exact Finset.univ.filter fun words => classifyStream n rounds cap words ≠ some (decide n.Prime)

theorem stream_failures_map (csharp : Bool) (n rounds cap : Nat)
    (large : 2 ^ 64 ≤ n) (positive : 0 < rounds) :
    streamFailures n rounds cap =
      (classificationFailures csharp n rounds cap).map (rawRelayout (n - 3) rounds cap).toEmbedding := by
  classical
  let transfer := rawRelayout (n - 3) rounds cap
  ext words
  obtain ⟨bytes, rfl⟩ := transfer.surjective words
  have sameEvent : transfer bytes ∈ streamFailures n rounds cap ↔
      bytes ∈ classificationFailures csharp n rounds cap := by
    change rawRelayout (n - 3) rounds cap bytes ∈ streamFailures n rounds cap ↔ _
    simp only [streamFailures, classificationFailures, CurveEntryRawOrderProbability.failures,
      Finset.mem_filter, Finset.mem_univ, true_and,
      classify_stream_value csharp n rounds cap bytes large positive]
  constructor
  · intro member
    exact Finset.mem_map.mpr ⟨bytes, sameEvent.mp member, rfl⟩
  · intro member
    obtain ⟨other, marked, same⟩ := Finset.mem_map.mp member
    have equal : other = bytes := transfer.injective same
    exact sameEvent.mpr (equal ▸ marked)

theorem large_field_stream_128 (csharp : Bool) (n rounds cap : Nat) (large : 2 ^ 64 ≤ n)
    (lowRounds : 65 ≤ rounds) (highRounds : rounds ≤ 256) (enoughDraws : 137 ≤ cap) :
    (streamFailures n rounds cap).card * 2 ^ 128 ≤ Fintype.card (RawStream (n - 3) rounds cap) := by
  rw [stream_failures_map csharp n rounds cap large (by omega), Finset.card_map,
    ← Fintype.card_congr (rawRelayout (n - 3) rounds cap)]
  exact CurveEntryCompositeSoundness.large_field_decision_128 csharp n rounds cap large lowRounds highRounds enoughDraws

end Cryptopals.CurveFieldSequentialProbability
