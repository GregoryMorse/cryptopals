import SEAControllerStateEnvelope

set_option autoImplicit false
set_option Elab.async false

/-! Original-selected-list bounds for every retained state field. These
are mathematical integer/list cells, not an allocator-specific RAM claim.
The actual prefix product divides the original full product, giving a
uniform CRT modulus width without assuming favorable auxiliary types. -/
namespace Cryptopals.SEAControllerEnvelopeBounds

open SEAObservationStepContext SchoofPrimeResidue SEAObservationCollectionProgram
open SEAControllerStateEnvelope SEAControllerPrimePartition59

variable {p : Nat} [Fact (Nat.Prime p)]

def fullProduct (selected : List (Auxiliary p)) : Nat := (selected.map Auxiliary.ell).prod

def candidateCells (observations : List SEAControllerFallback.Observation) : Nat :=
  (observations.map (fun item => item.candidates.length)).sum

def retainedCells (state : State) : Nat :=
  state.observations.length+candidateCells state.observations+2*state.cache.length+
    (if state.ordinary.isSome then 2 else 0)+1

theorem candidate_length (config : Configuration p) (selected : List (Auxiliary p)) (state : State)
    (invariant : Invariant config selected state) (item : SEAControllerFallback.Observation) (member : item ∈ state.observations) :
    1 ≤ item.candidates.length ∧ item.candidates.length ≤ SEAObservationCollectionWork.maximum selected := by
  have good := invariant.sound.1 item member
  exact ⟨List.length_pos_iff.mpr good.2.1, good.2.2.2.1.trans (observation_modulus config selected state invariant item member)⟩

theorem observation_bits (config : Configuration p) (selected : List (Auxiliary p)) (state : State)
    (invariant : Invariant config selected state) (item : SEAControllerFallback.Observation) (member : item ∈ state.observations) :
    item.ell.natAbs.size ≤ (SEAObservationCollectionWork.maximum selected).size ∧
      item.candidates.length.size ≤ (SEAObservationCollectionWork.maximum selected).size ∧
      ∀ value ∈ item.candidates, value.natAbs.size ≤ (SEAObservationCollectionWork.maximum selected).size := by
  have good := invariant.sound.1 item member
  have modulus := observation_modulus config selected state invariant item member
  have positive := good.1
  have absBound : item.ell.natAbs ≤ SEAObservationCollectionWork.maximum selected := by omega
  refine ⟨Nat.size_le_size absBound, Nat.size_le_size (candidate_length config selected state invariant item member).2, ?_⟩
  intro value belongs
  have canonical := good.2.2.2.2.2 value belongs
  apply SchoofCrtStepWork.canonical_bits value item.ell.toNat (SEAObservationCollectionWork.maximum selected).size
  · omega
  · exact Nat.size_le_size modulus

theorem cache_and_check_counts (config : Configuration p) (selected : List (Auxiliary p)) (state : State)
    (invariant : Invariant config selected state) :
    state.cache.length ≤ selected.length ∧ state.crossChecks ≤ selected.length :=
  ⟨invariant.storage.1.trans (observation_length config selected state invariant),
    invariant.storage.2.1.trans (observation_length config selected state invariant)⟩

theorem cache_entry_bits (config : Configuration p) (selected : List (Auxiliary p)) (state : State)
    (invariant : Invariant config selected state) (entry : Nat × Int) (member : entry ∈ state.cache) :
    entry.1.size ≤ (SEAObservationCollectionWork.maximum selected).size ∧
      entry.2.natAbs.size ≤ (SEAObservationCollectionWork.maximum selected).size := by
  have good := invariant.sound.2.1 entry member
  have width := Nat.size_le_size (invariant.storage.2.2 entry member)
  refine ⟨width, ?_⟩
  have positive : (0 : Int) < (entry.1 : Int) := by exact_mod_cast good.1.pos
  apply SchoofCrtStepWork.canonical_bits entry.2 entry.1 (SEAObservationCollectionWork.maximum selected).size
  · rw [good.2]
    exact ⟨Int.emod_nonneg _ (ne_of_gt positive), Int.emod_lt_of_pos _ positive⟩
  · exact width

theorem ordinary_entry_bits (config : Configuration p) (selected : List (Auxiliary p)) (state : State)
    (invariant : Invariant config selected state) (entry : SEAObservationOrdinaryWork.Witness)
    (found : state.ordinary = some entry) :
    entry.1.size ≤ (SEAObservationCollectionWork.maximum selected).size ∧
      entry.2.natAbs.size ≤ (SEAObservationCollectionWork.maximum selected).size := by
  have good := invariant.sound.2.2.2.1
  rw [found] at good
  have width := Nat.size_le_size (invariant.ordinary entry found)
  refine ⟨width, ?_⟩
  have positive : (0 : Int) < (entry.1 : Int) := by exact_mod_cast good.1.pos
  apply SchoofCrtStepWork.canonical_bits entry.2 entry.1 (SEAObservationCollectionWork.maximum selected).size
  · rw [good.2.1]
    exact ⟨Int.emod_nonneg _ (ne_of_gt positive), Int.emod_lt_of_pos _ positive⟩
  · exact width

theorem full_product_positive (selected : List (Auxiliary p)) : 0 < fullProduct selected := by
  induction selected with
  | nil => exact Nat.zero_lt_one
  | cons step rest ih => exact Nat.mul_pos (auxiliary_positive step) ih

theorem modulus_divides (config : Configuration p) (selected : List (Auxiliary p)) (state : State)
    (invariant : Invariant config selected state) : product state.observations ∣ fullProduct selected := by
  obtain ⟨tail, same⟩ := invariant.moduliPrefix
  refine ⟨(tail.map Int.toNat).prod, ?_⟩
  have multiplied := congrArg (fun rows : List Int => (rows.map Int.toNat).prod) same
  simpa only [fullProduct, product, List.map_append, List.prod_append, List.map_map,
    Function.comp_def, Int.toNat_natCast] using multiplied.symm

theorem modulus_bounds (config : Configuration p) (selected : List (Auxiliary p)) (state : State)
    (invariant : Invariant config selected state) :
    product state.observations ≤ fullProduct selected ∧
      (product state.observations).size ≤ (fullProduct selected).size := by
  have bounded := Nat.le_of_dvd (full_product_positive selected) (modulus_divides config selected state invariant)
  exact ⟨bounded, Nat.size_le_size bounded⟩

theorem sum_lengths (observations : List SEAControllerFallback.Observation) (maximum : Nat)
    (bounded : ∀ item ∈ observations, item.candidates.length ≤ maximum) :
    candidateCells observations ≤ observations.length*maximum := by
  induction observations with
  | nil => simp only [candidateCells, List.map_nil, List.sum_nil, List.length_nil, Nat.zero_mul, le_refl]
  | cons item rest ih =>
      have first := bounded item List.mem_cons_self
      have later := ih (fun row member => bounded row (List.mem_cons_of_mem _ member))
      simp only [candidateCells, List.map_cons, List.sum_cons, List.length_cons, Nat.add_mul, Nat.one_mul] at later ⊢
      omega

theorem candidate_cells (config : Configuration p) (selected : List (Auxiliary p)) (state : State)
    (invariant : Invariant config selected state) :
    candidateCells state.observations ≤ selected.length*SEAObservationCollectionWork.maximum selected :=
  (sum_lengths state.observations _ (fun item member => (candidate_length config selected state invariant item member).2)).trans
    (Nat.mul_le_mul_right _ (observation_length config selected state invariant))

theorem retained_cells (config : Configuration p) (selected : List (Auxiliary p)) (state : State)
    (invariant : Invariant config selected state) :
    retainedCells state ≤ selected.length*(SEAObservationCollectionWork.maximum selected+3)+3 := by
  have count := observation_length config selected state invariant
  have cache := (cache_and_check_counts config selected state invariant).1
  have candidates := candidate_cells config selected state invariant
  unfold retainedCells
  split <;> nlinarith

end Cryptopals.SEAControllerEnvelopeBounds
