import SEACrtCombinationWork

set_option autoImplicit false
set_option Elab.async false

/-! Complete-set semantics, not merely presence of one distinguished
trace. Repeated input residues remain repeated list entries. -/
namespace Cryptopals.SEACrtCombinationState

open SEAControllerFallback SEAControllerExactCompletion SEAControllerCombinationList
open SEAControllerCompositeInverse59 SEAControllerPrimePartition59 SEACrtCombinationWork

theorem returned_canonical (observations : List Observation) (csharp : Bool) (modulus : Nat) (values : List Int)
    (positive : 0 < modulus) (canonical : ∀ value ∈ values, 0 ≤ value ∧ value < modulus)
    (state : Nat × List Int) (returned : (run observations csharp modulus values).result = some state) :
    0 < state.1 ∧ ∀ value ∈ state.2, 0 ≤ value ∧ value < state.1 := by
  induction observations generalizing modulus values with
  | nil =>
      have same := Option.some.inj returned
      subst state
      exact ⟨positive, canonical⟩
  | cons item rest ih =>
      unfold run at returned
      dsimp only at returned
      split at returned
      · cases returned
      · rename_i inv found
        have domain := SEAFieldInverseWork.returned_canonical csharp item.ell.toNat modulus inv found
        exact ih (modulus * item.ell.toNat) _ (Nat.mul_pos positive (by omega))
          (rows_canonical csharp modulus item.ell.toNat inv item.candidates values positive (by omega)) returned

theorem returned_modulus (observations : List Observation) (csharp : Bool) (modulus : Nat) (values : List Int)
    (state : Nat × List Int) (returned : (run observations csharp modulus values).result = some state) :
    state.1 = modulus * product observations := by
  induction observations generalizing modulus values with
  | nil =>
      have same := Option.some.inj returned
      simp only [← same, product, List.map_nil, List.prod_nil, Nat.mul_one]
  | cons item rest ih =>
      unfold run at returned
      dsimp only at returned
      split at returned
      · cases returned
      · have later := ih (modulus * item.ell.toNat) _ returned
        simpa only [product, List.map_cons, List.prod_cons, Nat.mul_assoc] using later

theorem returned_length (observations : List Observation) (csharp : Bool) (modulus : Nat) (values : List Int)
    (state : Nat × List Int) (returned : (run observations csharp modulus values).result = some state) :
    state.2.length = observations.foldl (fun count item => count * item.candidates.length) values.length := by
  induction observations generalizing modulus values with
  | nil => exact congrArg (fun pair => pair.2.length) (Option.some.inj returned).symm
  | cons item rest ih =>
      unfold run at returned
      dsimp only at returned
      split at returned
      · cases returned
      · have later := ih (modulus * item.ell.toNat) _ returned
        simpa only [rows_length, List.foldl_cons] using later

theorem preserve_mod (inverse : Int → Int → Int) (observations : List Observation)
    (modulus divisor : Int) (values : List Int) (divides : divisor ∣ modulus)
    (value : Int) (member : value ∈ (combinations inverse observations modulus values).2) :
    ∃ start ∈ values, value ≡ start [ZMOD divisor] := by
  induction observations generalizing modulus values with
  | nil => exact ⟨value, member, Int.ModEq.refl _⟩
  | cons item rest ih =>
      obtain ⟨middle, middleMember, congruent⟩ := ih (modulus * item.ell) _
        (dvd_mul_of_dvd_left divides item.ell) member
      obtain ⟨start, startMember, mapped⟩ := List.mem_flatMap.mp middleMember
      obtain ⟨residue, _, same⟩ := List.mem_map.mp mapped
      subst middle
      have step : SchoofTraceCRT.crtStep start modulus item.ell residue (inverse modulus item.ell) ≡ start [ZMOD modulus] :=
        SchoofTraceCRT.crtStep_preserves_old _ _ _ _ _
      exact ⟨start, startMember, congruent.trans (step.of_dvd divides)⟩

theorem combinations_sound (observations : List Observation) (modulus : Nat) (values : List Int)
    (positive : 0 < modulus) (ready : PrimeReady observations modulus) (value : Int)
    (member : value ∈ (combinations inverse observations modulus values).2) :
    ∀ item ∈ observations, Retains value item := by
  induction observations generalizing modulus values with
  | nil => simp
  | cons head rest ih =>
      obtain ⟨ellPositive, _, coprime, tail⟩ := ready
      have cast : (head.ell.toNat : Int) = head.ell := Int.toNat_of_nonneg (by omega)
      have updated : ((modulus * head.ell.toNat : Nat) : Int) = (modulus : Int) * head.ell := by
        simp only [Nat.cast_mul, cast]
      intro item itemMember
      rcases List.mem_cons.mp itemMember with same | later
      · subst item
        obtain ⟨middle, middleMember, congruent⟩ := preserve_mod inverse rest ((modulus : Int) * head.ell) head.ell
          (extend modulus head.ell (inverse modulus head.ell) values head.candidates)
          (dvd_mul_left head.ell modulus) value member
        obtain ⟨start, _, mapped⟩ := List.mem_flatMap.mp middleMember
        obtain ⟨residue, residueMember, same⟩ := List.mem_map.mp mapped
        subst middle
        have inverseLaw := inverse_correct modulus head.ell (by exact_mod_cast positive) ellPositive
          (by rw [← cast]; simpa only [Int.natAbs_natCast] using coprime)
        have matched := SchoofTraceCRT.crtStep_matches_new start modulus head.ell residue (inverse modulus head.ell) inverseLaw
        refine ⟨?_, List.mem_map.mpr ⟨residue, residueMember, congruent.eq.trans matched |>.symm⟩⟩
        intro empty
        rw [empty] at residueMember
        cases residueMember
      · apply ih (modulus * head.ell.toNat) _ (Nat.mul_pos positive (by omega)) tail
          (by simpa only [combinations, updated] using member) item later

theorem exact_canonical_set (csharp : Bool) (observations : List Observation) (ready : PrimeReady observations 1)
    (value : Int) :
    value ∈ (combinations inverse observations 1 [0]).2 ↔
      (0 ≤ value ∧ value < (product observations : Int)) ∧ ∀ item ∈ observations, Retains value item := by
  have source := source_result csharp observations ready
  have canonical := returned_canonical observations csharp 1 [0] (by omega) (by simp) _ source
  have modulus := modulus_result observations 1 [0] ready
  have modulus' : (combinations inverse observations 1 [0]).1 = (product observations : Int) := by
    simpa only [Nat.cast_one, Nat.one_mul] using modulus
  have period : ((combinations inverse observations 1 [0]).1.toNat : Int) = (product observations : Int) := by
    simpa only [Int.toNat_natCast] using congrArg (fun z : Int => (z.toNat : Int)) modulus'
  constructor
  · intro member
    refine ⟨?_, combinations_sound observations 1 [0] (by omega) ready value member⟩
    simpa only [period] using canonical.2 value member
  · intro valid
    obtain ⟨state, returned, witness, member, correct⟩ := contains_every_compatible value csharp observations ready valid.2
    have same := Option.some.inj (source.symm.trans returned)
    rw [← same] at member correct
    rw [period, Int.emod_eq_of_lt valid.1.1 valid.1.2] at correct
    simpa only [← correct] using member

end Cryptopals.SEACrtCombinationState
