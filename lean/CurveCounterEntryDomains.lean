import SchoofOddSelectorPublic
import SchoofClassicalSelectorProgram
import SEAObservationEntryWork

set_option autoImplicit false
set_option Elab.async false

/-! Original-input C# entry/selector counter domains, separate from the
later polynomial-allocation/height substitutions. Configured negative
matching budgets are rejected by the actual entry, not silently coerced. -/
namespace Cryptopals.CurveCounterEntryDomains

open SchoofOddSelectorPublic (curveCutoff)

def Supported (csharp : Bool) (field : Nat) (raw : Option Int) : Prop :=
  csharp = true → field.size ≤ 33550335 ∧ (raw = none → field.size ≤ 46340) ∧
    ∀ value, raw = some value → value ≤ 2147483647

theorem default_matching_fits (field : Nat) (bits : field.size ≤ 46340) : field.size*field.size ≤ 2147483647 := by
  have compared := Nat.mul_le_mul bits bits
  norm_num at compared
  omega

theorem selector_and_root_fit (field : Nat) (bits : field.size ≤ 33550335) :
    4*curveCutoff field ≤ 2147483647 ∧ field.size ≤ 2147483647 ∧ (field.size+1)/2 ≤ 2147483647 := by
  exact ⟨SchoofPrimeProductBound.int32_search_domain field bits, by omega, by omega⟩

theorem fuel_and_allowance_fit (field target : Nat) (bits : field.size ≤ 33550335) (within : target ≤ 4*field) :
    SchoofOddSelectorProgram.fuel target ≤ 2147483647 ∧ SchoofClassicalSelectorProgram.allowance target ≤ 2147483647 := by
  have fuel := SchoofOddSelectorPublic.fuel_bits target
  have targetBits := Nat.size_le_size within
  have product := SchoofTrialPrimeWork.product_bits 4 field 3 field.size (by decide) (Nat.le_refl _)
  unfold SchoofOddSelectorProgram.fuel at fuel ⊢
  unfold SchoofClassicalSelectorProgram.allowance
  omega

theorem matching_value_fits (field : Nat) (raw : Option Int)
    (defaultDomain : raw = none → field.size ≤ 46340)
    (explicitDomain : ∀ value, raw = some value → value ≤ 2147483647) :
    SEAObservationEntryWork.matchingValue field raw ≤ 2147483647 := by
  cases raw with
  | none =>
      have bounded := default_matching_fits field (defaultDomain rfl)
      change ((field.size*field.size : Nat) : Int) ≤ 2147483647
      exact_mod_cast bounded
  | some value => simpa only [SEAObservationEntryWork.matchingValue, Option.getD_some] using explicitDomain value rfl

theorem selector_room (csharp : Bool) (field : Nat) (raw : Option Int) (supported : Supported csharp field raw) :
    csharp = true → 4*curveCutoff field ≤ 2147483647 :=
  fun host => (selector_and_root_fit field (supported host).1).1

theorem accepted_matching_domain (csharp : Bool) (field : Nat) (a b : Int) (raw : Option Int) (rounds cap : Nat)
    (tables : SEAEntryPrimalityWork.Tables) (supported : Supported csharp field raw)
    (accepted : (SEAObservationEntryWork.compute csharp field a b raw rounds cap tables).accepted = true) :
    csharp = true → 0 ≤ SEAObservationEntryWork.matchingValue field raw ∧ SEAObservationEntryWork.matchingValue field raw ≤ 2147483647 := by
  intro host
  have conditions := (SEAObservationEntryWork.accepted_iff csharp field a b raw rounds cap tables).mp accepted
  have limits := supported host
  exact ⟨conditions.2.2, matching_value_fits field raw limits.2.1 limits.2.2⟩

end Cryptopals.CurveCounterEntryDomains
