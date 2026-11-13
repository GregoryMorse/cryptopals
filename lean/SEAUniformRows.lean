import SEAControllerEnvelopeWidths
import SEACrtPreparationWork
import SEAResolveCrtDomain
import SEARestrictionProductWork

set_option autoImplicit false
set_option Elab.async false

/-! Uniform bounds on raw observation rows, their filters and computed
groups. These interfaces remove generated row arrays from later prices.
Canonical signed values are inherited from the actual state envelope. -/
namespace Cryptopals.SEAUniformRows

open SEAControllerFallback SEAControllerStateEnvelope SchoofCrtStepWork

structure Row (maximum : Nat) (item : Observation) : Prop where
  modulus : item.ell.toNat ≤ maximum
  modulusBits : item.ell.natAbs.size ≤ maximum.size
  candidates : item.candidates.length ≤ maximum
  values : ∀ value ∈ item.candidates, value.natAbs.size ≤ maximum.size

structure Bounded (count maximum : Nat) (observations : List Observation) : Prop where
  length : observations.length ≤ count
  rows : ∀ item ∈ observations, Row maximum item

theorem from_envelope {p : Nat} [Fact (Nat.Prime p)] (config : SEAObservationStepContext.Configuration p)
    (selected : List (SchoofPrimeResidue.Auxiliary p)) (state : SEAObservationCollectionProgram.State)
    (invariant : Invariant config selected state) :
    Bounded selected.length (SEAObservationCollectionWork.maximum selected) state.observations := by
  refine ⟨observation_length config selected state invariant, ?_⟩
  intro item member
  have widths := SEAControllerEnvelopeBounds.observation_bits config selected state invariant item member
  exact ⟨observation_modulus config selected state invariant item member, widths.1,
    (SEAControllerEnvelopeBounds.candidate_length config selected state invariant item member).2, widths.2.2⟩

theorem of_members (count maximum : Nat) (source target : List Observation) (bounded : Bounded count maximum source)
    (length : target.length ≤ count) (members : ∀ item ∈ target, item ∈ source) : Bounded count maximum target :=
  ⟨length, fun item member => bounded.rows item (members item member)⟩

theorem filter_bounded (count maximum : Nat) (observations : List Observation) (predicate : Observation → Bool)
    (bounded : Bounded count maximum observations) : Bounded count maximum (observations.filter predicate) :=
  of_members count maximum observations _ bounded ((List.length_filter_le _ _).trans bounded.length)
    (fun _ member => (List.mem_filter.mp member).1)

theorem value_fold (values : List Int) (width : Nat) (bounded : ∀ value ∈ values, value.natAbs.size ≤ width) :
    SEACrtCombinationWork.candidateBits values ≤ width := by
  induction values with
  | nil => exact Nat.zero_le _
  | cons value rest ih =>
      exact max_le (bounded value List.mem_cons_self) (ih (fun item member => bounded item (List.mem_cons_of_mem _ member)))

theorem chosen_bits (maximum : Nat) (item : Observation) (bounded : Row maximum item) :
    (chosen item).natAbs.size ≤ maximum.size := by
  cases found : item.candidates with
  | nil => simp only [chosen, found, List.head?_nil, Option.getD_none, Int.natAbs_zero, Nat.size_zero]; exact Nat.zero_le _
  | cons value rest =>
      simpa only [chosen, found, List.head?_cons, Option.getD_some] using
        bounded.values value (by rw [found]; exact List.mem_cons_self)

theorem ell_sum (observations : List Observation) (maximum : Nat) (bounded : ∀ item ∈ observations, Row maximum item) :
    SEARestrictionProductWork.ellBits observations ≤ observations.length*maximum.size := by
  induction observations with
  | nil => simp only [SEARestrictionProductWork.ellBits, List.length_nil, Nat.zero_mul, le_refl]
  | cons item rest ih =>
      have first := Nat.size_le_size (bounded item List.mem_cons_self).modulus
      have later := ih (fun row member => bounded row (List.mem_cons_of_mem _ member))
      simp only [SEARestrictionProductWork.ellBits, List.length_cons, Nat.add_mul, Nat.one_mul]
      omega

theorem count_sum (observations : List Observation) (maximum : Nat) (bounded : ∀ item ∈ observations, Row maximum item) :
    SEACrtPartitionWork.remainingBits observations ≤ observations.length*maximum.size := by
  induction observations with
  | nil => simp only [SEACrtPartitionWork.remainingBits, List.map_nil, List.sum_nil, List.length_nil, Nat.zero_mul, le_refl]
  | cons item rest ih =>
      have first := Nat.size_le_size (bounded item List.mem_cons_self).candidates
      have later := ih (fun row member => bounded row (List.mem_cons_of_mem _ member))
      simp only [SEACrtPartitionWork.remainingBits, List.map_cons, List.sum_cons, List.length_cons, Nat.add_mul, Nat.one_mul] at later ⊢
      omega

theorem product_size (count maximum : Nat) (observations : List Observation) (bounded : Bounded count maximum observations) :
    (SEAControllerPrimePartition59.product observations).size ≤ 1+count*maximum.size := by
  have computed := SEARestrictionProductWork.returned_width observations 1
  simp only [SEARestrictionProductWork.returned_value, Nat.one_mul, Nat.size_one] at computed
  have sum := (ell_sum observations maximum bounded.rows).trans (Nat.mul_le_mul_right _ bounded.length)
  omega

theorem count_fold_size (observations : List Observation) (maximum seed : Nat)
    (bounded : ∀ item ∈ observations, Row maximum item) :
    (observations.foldl (fun count item => count*item.candidates.length) seed).size ≤ seed.size+observations.length*maximum.size := by
  induction observations generalizing seed with
  | nil => simp only [List.foldl_nil, List.length_nil, Nat.zero_mul, Nat.add_zero, le_refl]
  | cons item rest ih =>
      have first := product_bits seed item.candidates.length seed.size maximum.size (Nat.le_refl _)
        (Nat.size_le_size (bounded item List.mem_cons_self).candidates)
      have later := ih (seed*item.candidates.length) (fun row member => bounded row (List.mem_cons_of_mem _ member))
      simp only [List.foldl_cons, List.length_cons, Nat.add_mul, Nat.one_mul]
      omega

theorem candidate_count_size (count maximum : Nat) (observations : List Observation) (bounded : Bounded count maximum observations) :
    (SEAControllerCombinationLengths.candidateCount observations).size ≤ 1+count*maximum.size := by
  have folded := count_fold_size observations maximum 1 bounded.rows
  simp only [Nat.size_one] at folded
  have scaled := Nat.mul_le_mul_right maximum.size bounded.length
  simpa only [SEAControllerCombinationLengths.candidateCount] using folded.trans (by omega)

theorem groups_bounded (count maximum : Nat) (observations : List Observation) (bounded : Bounded count maximum observations) :
    Bounded count maximum (SEACrtPreparationProgram.groups observations).left ∧
      Bounded count maximum (SEACrtPreparationProgram.groups observations).right := by
  have permutation := (SEACrtPreparationProgram.groups_valid observations).2
  have length := permutation.length_eq
  have countBound := bounded.length
  simp only [List.length_append] at length
  exact ⟨of_members count maximum observations _ bounded (by omega)
      (fun item member => permutation.mem_iff.mp (List.mem_append_left _ member)),
    of_members count maximum observations _ bounded (by omega)
      (fun item member => permutation.mem_iff.mp (List.mem_append_right _ member))⟩

theorem singleton_parameters (csharp : Bool) (count maximum : Nat) (observations : List Observation)
    (bounded : Bounded count maximum observations) (ready : SEAControllerExactCompletion.PrimeReady observations 1) :
    (SEAControllerSingletonState59.singleState observations).1.natAbs.size ≤ 1+count*maximum.size ∧
      (SEAControllerSingletonState59.singleState observations).2.size ≤ 1+count*maximum.size ∧
      Bounded count maximum (SEAControllerSingletonState59.restrictions observations) := by
  have singles := filter_bounded count maximum observations (fun item => decide (item.candidates.length=1)) bounded
  have modulus := product_size count maximum _ singles
  change (SEAControllerPrimePartition59.product (SEAControllerSingletonState59.singles observations)).size ≤ 1+count*maximum.size at modulus
  rw [← SEAResolveCrtDomain.single_modulus observations] at modulus
  exact ⟨canonical_bits _ _ _ (SEAResolveCrtDomain.single_canonical csharp observations ready) modulus, modulus,
    filter_bounded count maximum observations (fun item => decide (item.candidates.length≠1)) bounded⟩

end Cryptopals.SEAUniformRows
