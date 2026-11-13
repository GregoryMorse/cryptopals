import SEAObservationStepContext
import SEAObservationCacheReadWork

set_option autoImplicit false
set_option Elab.async false

/-! The actual refinement residue source: a paid exact-cache read in
verified mode, otherwise one fresh complete manual Schoof execution.
Returned residues are canonical actual trace residues, never oracle inputs. -/
namespace Cryptopals.SEARefinementResidueWork

open SEAObservationStepContext SEAObservationCacheWork SchoofPrimeResidue

variable {p : Nat} [Fact (Nat.Prime p)]

structure Report where
  result : Option Int
  work : Nat
  retained : Nat
  exactCalls : Nat

def cacheBits : Cache → Nat
  | [] => 0
  | (key, value) :: rest => max (max key.size value.natAbs.size) (cacheBits rest)

def width (step : Auxiliary p) (cache : Cache) : Nat := step.ell.size+cacheBits cache+cache.length.size+2

noncomputable def compute (config : Configuration p) (step : Auxiliary p) (cache : Cache) : Report :=
  if config.verifyObservations then
    let cached := SEAObservationCacheReadWork.run step.ell cache.length cache
    ⟨cached.value, cached.work+3, 0, 0⟩
  else
    let fresh := SEAObservationStepContext.exact config step
    ⟨fresh.result.map (fun value : Nat => (value : Int)), fresh.work+3, fresh.retained, 1⟩

noncomputable def budget (config : Configuration p) (step : Auxiliary p) (cache : Cache) : Nat :=
  if config.verifyObservations then SEAObservationCacheReadWork.budget (width step cache) cache.length cache.length+3
  else SEAObservationStepContext.exactBudget config step+3

attribute [local irreducible] SEAObservationStepContext.exact SEAObservationStepContext.exactBudget SEAObservationCacheReadWork.run

theorem entry_bits (cache : Cache) (entry : Nat × Int) (member : entry ∈ cache) :
    entry.1.size ≤ cacheBits cache ∧ entry.2.natAbs.size ≤ cacheBits cache := by
  induction cache with
  | nil => cases member
  | cons head rest ih =>
      rcases List.mem_cons.mp member with same | later
      · subst entry
        exact ⟨(Nat.le_max_left _ _).trans (Nat.le_max_left _ _), (Nat.le_max_right _ _).trans (Nat.le_max_left _ _)⟩
      · obtain ⟨key, value⟩ := ih later
        exact ⟨key.trans (Nat.le_max_right _ _), value.trans (Nat.le_max_right _ _)⟩

theorem unchecked_result (config : Configuration p) (step : Auxiliary p) (cache : Cache)
    (unchecked : config.verifyObservations = false) :
    (compute config step cache).result = some (residue config step) := by
  have natural := Int.toNat_of_nonneg (residue_canonical config step).1
  simp only [compute, unchecked, Bool.false_eq_true, ite_false, exact_result, Option.map_some, natural]

theorem verified_result (config : Configuration p) (step : Auxiliary p) (cache : Cache) (value : Int)
    (checked : config.verifyObservations = true) (found : lookup step.ell cache = some value) :
    (compute config step cache).result = some value := by
  simp only [compute, checked, ite_true, SEAObservationCacheReadWork.computed_value, found]

theorem exact_calls (config : Configuration p) (step : Auxiliary p) (cache : Cache) :
    (compute config step cache).exactCalls = if config.verifyObservations then 0 else 1 := by
  unfold compute
  split <;> rfl

theorem returned_exact (config : Configuration p) (step : Auxiliary p) (cache : Cache)
    (sound : ∀ entry ∈ cache, entry.2 = trace config % (entry.1 : Int)) (value : Int)
    (returned : (compute config step cache).result = some value) : value = residue config step := by
  by_cases checked : config.verifyObservations = true
  · have found : (SEAObservationCacheReadWork.run step.ell cache.length cache).value = some value := by
      simpa only [compute, checked, ite_true] using returned
    simpa only [SEAObservationStepContext.residue] using sound (step.ell, value)
      (SEAObservationCacheReadWork.found_entry step.ell cache.length cache value found)
  · have unchecked := Bool.eq_false_iff.mpr checked
    rw [unchecked_result config step cache unchecked] at returned
    exact (Option.some.inj returned).symm

theorem returned_width (config : Configuration p) (step : Auxiliary p) (cache : Cache)
    (sound : ∀ entry ∈ cache, entry.2 = trace config % (entry.1 : Int)) (value : Int)
    (returned : (compute config step cache).result = some value) : value.natAbs.size ≤ step.ell.size := by
  rw [returned_exact config step cache sound value returned]
  exact SchoofCrtStepWork.canonical_bits _ step.ell step.ell.size (residue_canonical config step) (Nat.le_refl _)

theorem no_missing (config : Configuration p) (step : Auxiliary p) (cache : Cache)
    (covered : config.verifyObservations = true → step.ell ∈ keys cache) :
    (compute config step cache).result ≠ none := by
  by_cases checked : config.verifyObservations = true
  · have present := covered checked
    simpa only [compute, checked, ite_true] using
      (fun missing => (SEAObservationCacheReadWork.none_iff step.ell cache.length cache).mp missing present)
  · rw [unchecked_result config step cache (Bool.eq_false_iff.mpr checked)]
    exact Option.some_ne_none _

theorem complete_cost (config : Configuration p) (step : Auxiliary p) (cache : Cache) :
    (compute config step cache).work + (compute config step cache).retained ≤ budget config step cache := by
  have fresh := exact_complete_cost config step
  have cached := SEAObservationCacheReadWork.complete_cost step.ell cache.length cache (width step cache)
    (by unfold width; omega)
    (fun entry member => by obtain ⟨key, value⟩ := entry_bits cache entry member; unfold width; exact ⟨by omega, by omega⟩)
  unfold compute budget
  split <;> dsimp only <;> omega

end Cryptopals.SEARefinementResidueWork
