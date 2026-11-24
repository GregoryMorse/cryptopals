import PartialFactorDecisionBound
import CurveEntryCertifiedPrimality

set_option autoImplicit false
set_option Elab.async false

/-! A checked partial-factor certificate adds an exact positive branch to the
curve-entry prime decision. The previous failure bound transfers by subset. -/
namespace Cryptopals.CurveEntryPartialFactorBound

open CurveEntryRawOrderProbability (Draws)
open PartialFactorPrimality (FactorRow)

def value (csharp : Bool) (n rounds cap : Nat) (tables : SEAEntryPrimalityWork.Tables)
    (certificate : Option PrattTree.Certificate) (candidate : Option (List FactorRow)) : Option Bool :=
  PartialFactorDecisionBound.augment n candidate
    (CurveEntryCertifiedPrimality.compute csharp n rounds cap tables certificate).value

noncomputable def failures (csharp : Bool) (n rounds cap : Nat)
    (certificate : Option PrattTree.Certificate) (candidate : Option (List FactorRow)) :
    Finset (Draws n rounds cap) :=
  CurveEntryRawOrderProbability.failures n rounds cap
    (fun table => value csharp n rounds cap table certificate candidate = some (decide n.Prime))

private theorem raw_failures_mono (n rounds cap : Nat)
    (oldCorrect newCorrect : SEAEntryPrimalityWork.Tables → Prop)
    (preserves : ∀ table, oldCorrect table → newCorrect table) :
    CurveEntryRawOrderProbability.failures n rounds cap newCorrect ⊆
      CurveEntryRawOrderProbability.failures n rounds cap oldCorrect := by
  classical
  intro bytes failing
  simp only [CurveEntryRawOrderProbability.failures, Finset.mem_filter,
    Finset.mem_univ, true_and] at failing ⊢
  exact fun oldGood => failing (preserves _ oldGood)

theorem failures_subset (csharp : Bool) (n rounds cap : Nat)
    (certificate : Option PrattTree.Certificate) (candidate : Option (List FactorRow)) :
    failures csharp n rounds cap certificate candidate ⊆
      CurveEntryCertifiedPrimality.failures csharp n rounds cap certificate := by
  apply raw_failures_mono
  intro table oldGood
  rcases PartialFactorDecisionBound.augment_correct_or_fallback n candidate
    (CurveEntryCertifiedPrimality.compute csharp n rounds cap table certificate).value with
    certified | same
  · exact certified
  · exact same.trans oldGood

theorem full_decision_128 (csharp : Bool) (n rounds cap : Nat)
    (certificate : Option PrattTree.Certificate) (candidate : Option (List FactorRow))
    (lowRounds : 65 ≤ rounds) (highRounds : rounds ≤ 256) (enoughDraws : 137 ≤ cap) :
    (failures csharp n rounds cap certificate candidate).card * 2 ^ 128 ≤
      Fintype.card (Draws n rounds cap) := by
  have cardinality := Finset.card_le_card (failures_subset csharp n rounds cap certificate candidate)
  exact (Nat.mul_le_mul_right (2 ^ 128) cardinality).trans
    (CurveEntryCertifiedPrimality.full_decision_128 csharp n rounds cap certificate
      lowRounds highRounds enoughDraws)

theorem zero_failures_of_certificate (csharp : Bool) (n rounds cap : Nat)
    (certificate : Option PrattTree.Certificate) (rows : List FactorRow)
    (accepted : PartialFactorPrimality.check n rows = true) :
    failures csharp n rounds cap certificate (some rows) = ∅ := by
  ext bytes
  simp [failures, CurveEntryRawOrderProbability.failures, value,
    PartialFactorDecisionBound.augment_certified n rows _ accepted]

theorem composite_value_eq_fallback (csharp : Bool) (n rounds cap : Nat)
    (tables : SEAEntryPrimalityWork.Tables) (certificate : Option PrattTree.Certificate)
    (candidate : Option (List FactorRow)) (composite : ¬ n.Prime) :
    value csharp n rounds cap tables certificate candidate =
      (CurveEntryCertifiedPrimality.compute csharp n rounds cap tables certificate).value :=
  PartialFactorDecisionBound.augment_composite n composite candidate _

end Cryptopals.CurveEntryPartialFactorBound
