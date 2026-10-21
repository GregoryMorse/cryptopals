import Timing32WideWord
import Mathlib.Probability.Independence.Basic
import Mathlib.Probability.HasLaw

/-! The accepted output law of fixed-width Challenge 32 bounded draws.
The final source bridge must instantiate the independent words at the
indices of `Timing32FullSchedule`. -/
namespace Cryptopals.NoisyTimingBudget

open Finset MeasureTheory ProbabilityTheory
open scoped ENNReal

theorem wide_uniform_accepted_residue (bound residue : ℕ)
    (positive : 0 < bound) (small : bound ≤ 8001)
    (residueBound : residue < bound) :
    uniformOn ((range (wideLimit bound) : Finset ℕ) : Set ℕ)
      {word : ℕ | word % bound = residue} =
      (1 / (bound : ENNReal)) := by
  let accepted : Finset ℕ := range (wideLimit bound)
  let fiber : Finset ℕ := accepted.filter (fun word => word % bound = residue)
  have intersect : (accepted : Set ℕ) ∩
      {word : ℕ | word % bound = residue} = (fiber : Set ℕ) := by
    ext word
    simp [accepted, fiber]
  rw [← uniformOn_inter_self (s := (accepted : Set ℕ))
    (t := {word : ℕ | word % bound = residue}) accepted.finite_toSet]
  rw [intersect, uniformOn_apply_finset]
  rw [inter_eq_right.mpr (show fiber ⊆ accepted from filter_subset _ _)]
  have count := wide_accepted_residue_count bound residue positive residueBound
  change (↑fiber.card : ENNReal) / (↑accepted.card : ENNReal) = _
  simp only [fiber, accepted] at count ⊢
  rw [count]
  simp only [card_range]
  let q : ℕ := 2 ^ 192 / bound
  have quotientPos : 0 < q :=
    Nat.div_pos (by omega) positive
  have limitEq : wideLimit bound = q * bound := by
    have divmod := Nat.mod_add_div (2 ^ 192) bound
    rw [Nat.mul_comm bound (2 ^ 192 / bound)] at divmod
    unfold wideLimit q
    omega
  rw [limitEq, Nat.mul_div_cancel q positive]
  simp only [Nat.cast_mul]
  have qNe : (↑q : ENNReal) ≠ 0 := by
    exact_mod_cast (Nat.ne_of_gt quotientPos)
  have qTop : (↑q : ENNReal) ≠ ⊤ := by simp
  rw [div_eq_mul_inv, ENNReal.mul_inv (Or.inl qNe) (Or.inl qTop)]
  rw [← mul_assoc, ENNReal.mul_inv_cancel qNe qTop, one_mul]
  simp [one_div]

/-- A residue event together with acceptance is an exact `1/bound`
fraction of the corresponding acceptance event. No approximation or
"almost uniform" substitution occurs here. -/
theorem wide_uniform_joint_cell (bound residue : ℕ)
    (positive : 0 < bound) (small : bound ≤ 8001)
    (residueBound : residue < bound) :
    uniformOn (wideWordSpace : Set ℕ)
      {word : ℕ | word < wideLimit bound ∧ word % bound = residue} =
      (1 / (bound : ENNReal)) *
        uniformOn (wideWordSpace : Set ℕ)
          {word : ℕ | word < wideLimit bound} := by
  have acceptedSpace : (wideWordSpace : Set ℕ) ∩
      {word : ℕ | word < wideLimit bound} =
      ((range (wideLimit bound) : Finset ℕ) : Set ℕ) := by
    ext word
    simp only [wideWordSpace, coe_range, Set.mem_inter_iff,
      Set.mem_ofPred_eq, Set.mem_Iio]
    have rem := Nat.mod_le (2 ^ 192) bound
    unfold wideLimit
    omega
  have intersection : {word : ℕ |
      word < wideLimit bound ∧ word % bound = residue} =
      {word : ℕ | word < wideLimit bound} ∩
        {word : ℕ | word % bound = residue} := by
    ext word
    rfl
  rw [intersection, uniformOn_inter (s := (wideWordSpace : Set ℕ))
    (t := {word : ℕ | word < wideLimit bound})
    (u := {word : ℕ | word % bound = residue})
    wideWordSpace.finite_toSet]
  rw [acceptedSpace, wide_uniform_accepted_residue bound residue positive small residueBound]

/-- For any finite fixed schedule of independent uniform 192-bit words,
conditioning on every call accepting yields the exact product law of the
requested residues. This identity avoids dividing by a possibly tiny
global acceptance probability. -/
theorem wide_fixed_schedule_joint_law
    {I Ω : Type*} [Fintype I] [MeasurableSpace Ω]
    (P : Measure Ω) [IsProbabilityMeasure P]
    (words : I → Ω → ℕ) (bounds residues : I → ℕ)
    (independent : iIndepFun words P)
    (uniform : ∀ index, HasLaw (words index)
      (uniformOn (wideWordSpace : Set ℕ)) P)
    (positive : ∀ index, 0 < bounds index)
    (small : ∀ index, bounds index ≤ 8001)
    (residueRange : ∀ index, residues index < bounds index) :
    P (⋂ index, {ω | words index ω < wideLimit (bounds index) ∧
      words index ω % bounds index = residues index}) =
      (∏ index : I, (1 / (bounds index : ENNReal))) *
        P (⋂ index, {ω | words index ω < wideLimit (bounds index)}) := by
  have jointProd := independent.measure_inter_preimage_eq_mul
    (Finset.univ : Finset I)
    (sets := fun index => {word : ℕ | word < wideLimit (bounds index) ∧
      word % bounds index = residues index})
    (by intro _ _; measurability)
  simp only [Finset.mem_univ, Set.iInter_true, Set.preimage_ofPred_eq] at jointProd
  have acceptedProd := independent.measure_inter_preimage_eq_mul
    (Finset.univ : Finset I)
    (sets := fun index => {word : ℕ | word < wideLimit (bounds index)})
    (by intro _ _; measurability)
  simp only [Finset.mem_univ, Set.iInter_true, Set.preimage_ofPred_eq] at acceptedProd
  have cell (index : I) :
      P {ω | words index ω < wideLimit (bounds index) ∧
        words index ω % bounds index = residues index} =
        (1 / (bounds index : ENNReal)) *
          P {ω | words index ω < wideLimit (bounds index)} := by
    rw [(uniform index).measure_eq (p := fun word : ℕ =>
      word < wideLimit (bounds index) ∧
        word % bounds index = residues index) (by measurability)]
    rw [(uniform index).measure_eq (p := fun word : ℕ =>
      word < wideLimit (bounds index)) (by measurability)]
    exact wide_uniform_joint_cell (bounds index) (residues index)
      (positive index) (small index) (residueRange index)
  calc
    P (⋂ index, {ω | words index ω < wideLimit (bounds index) ∧
        words index ω % bounds index = residues index}) =
        ∏ index : I, P {ω | words index ω < wideLimit (bounds index) ∧
          words index ω % bounds index = residues index} := by
      simpa using jointProd
    _ = ∏ index : I, ((1 / (bounds index : ENNReal)) *
        P {ω | words index ω < wideLimit (bounds index)}) := by
      apply Finset.prod_congr rfl
      intro index _
      exact cell index
    _ = (∏ index : I, (1 / (bounds index : ENNReal))) *
        (∏ index : I, P {ω | words index ω < wideLimit (bounds index)}) := by
      rw [Finset.prod_mul_distrib]
    _ = _ := by rw [← acceptedProd]

def wideAcceptedTable {I Ω : Type*} (words : I → Ω → ℕ)
    (bounds : I → ℕ) : Set Ω :=
  {ω | ∀ index, words index ω < wideLimit (bounds index)}

/-- Every atom of the accepted residue table has exactly the mass of a
uniform product atom, scaled by the chance that all words are accepted.
Dependent `Fin (bound i)` coordinates make out-of-range residues impossible. -/
theorem wide_accepted_table_atom_law
    {I Ω : Type*} [Fintype I] [MeasurableSpace Ω]
    (P : Measure Ω) [IsProbabilityMeasure P]
    (words : I → Ω → ℕ) (bounds : I → ℕ)
    (independent : iIndepFun words P)
    (uniform : ∀ index, HasLaw (words index)
      (uniformOn (wideWordSpace : Set ℕ)) P)
    (positive : ∀ index, 0 < bounds index)
    (small : ∀ index, bounds index ≤ 8001)
    (residue : ∀ index, Fin (bounds index)) :
    P (wideAcceptedTable words bounds ∩
      {ω | ∀ index, words index ω % bounds index = (residue index).val}) =
      P (wideAcceptedTable words bounds) *
        (∏ index : I, (1 / (bounds index : ENNReal))) := by
  have event : wideAcceptedTable words bounds ∩
      {ω | ∀ index, words index ω % bounds index = (residue index).val} =
      ⋂ index, {ω | words index ω < wideLimit (bounds index) ∧
        words index ω % bounds index = (residue index).val} := by
    ext ω
    simp only [wideAcceptedTable, Set.mem_inter_iff, Set.mem_ofPred_eq,
      Set.mem_iInter]
    aesop
  rw [event, wide_fixed_schedule_joint_law P words bounds
    (fun index => (residue index).val) independent uniform positive small
    (fun index => (residue index).isLt)]
  have accepted :
      (⋂ index, {ω | words index ω < wideLimit (bounds index)}) =
        wideAcceptedTable words bounds := by
    ext ω
    simp [wideAcceptedTable]
  rw [accepted, mul_comm]

/-- Sum the exact atom law over an arbitrary finite event of accepted
residue tables. The scale factor is the probability of no rejection. -/
theorem wide_accepted_table_finite_event_law
    {I Ω : Type*} [Fintype I] [MeasurableSpace Ω]
    (P : Measure Ω) [IsProbabilityMeasure P]
    (words : I → Ω → ℕ) (bounds : I → ℕ)
    (measurableWords : ∀ index, Measurable (words index))
    (independent : iIndepFun words P)
    (uniform : ∀ index, HasLaw (words index)
      (uniformOn (wideWordSpace : Set ℕ)) P)
    (positive : ∀ index, 0 < bounds index)
    (small : ∀ index, bounds index ≤ 8001)
    (event : Finset (∀ index, Fin (bounds index))) :
    P (wideAcceptedTable words bounds ∩
      {ω | (fun index =>
        (⟨words index ω % bounds index,
          Nat.mod_lt _ (positive index)⟩ : Fin (bounds index))) ∈ event}) =
      (event.card : ENNReal) *
        (P (wideAcceptedTable words bounds) *
          (∏ index : I, (1 / (bounds index : ENNReal)))) := by
  let result : Ω → ∀ index, Fin (bounds index) := fun ω index =>
    ⟨words index ω % bounds index, Nat.mod_lt _ (positive index)⟩
  have measurableResult : Measurable result := by
    apply measurable_pi_iff.mpr
    intro index
    exact (measurable_of_countable (fun word : ℕ =>
      (⟨word % bounds index,
        Nat.mod_lt _ (positive index)⟩ : Fin (bounds index)))).comp
        (measurableWords index)
  have acceptedMeasurable : MeasurableSet (wideAcceptedTable words bounds) := by
    simp only [wideAcceptedTable]
    measurability
  have fiber (row : ∀ index, Fin (bounds index)) :
      result ⁻¹' {row} =
        {ω | ∀ index, words index ω % bounds index = (row index).val} := by
    ext ω
    simp only [Set.mem_preimage, Set.mem_singleton_iff, Set.mem_ofPred_eq]
    constructor
    · intro equal index
      exact congrArg Fin.val (congrFun equal index)
    · intro all
      funext index
      exact Fin.ext (all index)
  have sum := sum_measure_preimage_singleton
    (μ := P.restrict (wideAcceptedTable words bounds)) event
    (by intro row _; exact (measurableSet_singleton row).preimage measurableResult)
  have each (row : ∀ index, Fin (bounds index)) :
      (P.restrict (wideAcceptedTable words bounds)) (result ⁻¹' {row}) =
        P (wideAcceptedTable words bounds) *
          (∏ index : I, (1 / (bounds index : ENNReal))) := by
    rw [Measure.restrict_apply (by measurability), Set.inter_comm, fiber]
    exact wide_accepted_table_atom_law P words bounds independent uniform
      positive small row
  calc
    P (wideAcceptedTable words bounds ∩ {ω | result ω ∈ event}) =
        (P.restrict (wideAcceptedTable words bounds)) (result ⁻¹' (event : Set _)) := by
      rw [Measure.restrict_apply (by measurability)]
      change P (wideAcceptedTable words bounds ∩ result ⁻¹' (event : Set _)) =
        P (result ⁻¹' (event : Set _) ∩ wideAcceptedTable words bounds)
      rw [Set.inter_comm]
    _ = ∑ row ∈ event,
        (P.restrict (wideAcceptedTable words bounds)) (result ⁻¹' {row}) := sum.symm
    _ = ∑ _row ∈ event, (P (wideAcceptedTable words bounds) *
          ∏ index : I, (1 / (bounds index : ENNReal))) := by
      apply Finset.sum_congr rfl
      intro row _
      exact each row
    _ = _ := by simp

/-- Uniform probability of a finite event on the dependent product of
bounded residues, with no table enumeration. -/
theorem wide_uniform_table_event
    {I : Type*} [Fintype I] (bounds : I → ℕ)
    (event : Finset (∀ index, Fin (bounds index))) :
    uniformOn (Set.univ : Set (∀ index, Fin (bounds index)))
      (event : Set (∀ index, Fin (bounds index))) =
      (event.card : ENNReal) /
        ∏ index : I, (bounds index : ENNReal) := by
  classical
  have univ : (Set.univ : Set (∀ index, Fin (bounds index))) =
      ((Finset.univ : Finset (∀ index, Fin (bounds index))) : Set _) := by simp
  rw [univ, uniformOn_apply_finset]
  simp only [univ_inter, card_univ, Fintype.card_pi, Fintype.card_fin,
    Nat.cast_prod]

/-- The accepted source event has no more probability than the ideal
uniform residue-table event. All rejected words are accounted for
separately by `wide_all_calls_rejection_bound`. -/
theorem wide_accepted_table_event_le_uniform
    {I Ω : Type*} [Fintype I] [MeasurableSpace Ω]
    (P : Measure Ω) [IsProbabilityMeasure P]
    (words : I → Ω → ℕ) (bounds : I → ℕ)
    (measurableWords : ∀ index, Measurable (words index))
    (independent : iIndepFun words P)
    (uniform : ∀ index, HasLaw (words index)
      (uniformOn (wideWordSpace : Set ℕ)) P)
    (positive : ∀ index, 0 < bounds index)
    (small : ∀ index, bounds index ≤ 8001)
    (event : Finset (∀ index, Fin (bounds index))) :
    P (wideAcceptedTable words bounds ∩
      {ω | (fun index =>
        (⟨words index ω % bounds index,
          Nat.mod_lt _ (positive index)⟩ : Fin (bounds index))) ∈ event}) ≤
      uniformOn (Set.univ : Set (∀ index, Fin (bounds index)))
        (event : Set (∀ index, Fin (bounds index))) := by
  rw [wide_accepted_table_finite_event_law P words bounds
    measurableWords independent uniform positive small event,
    wide_uniform_table_event]
  have factor : (∏ index : I, (1 / (bounds index : ENNReal))) =
      1 / (∏ index : I, (bounds index : ENNReal)) := by
    rw [ENNReal.prod_div_distrib_of_ne_top (s := Finset.univ)
      (g := fun index => (bounds index : ENNReal)) (by intro index _; simp)]
    simp
  rw [factor]
  have probability : P (wideAcceptedTable words bounds) ≤ 1 := by
    simpa using (measure_mono
      (Set.subset_univ (wideAcceptedTable words bounds)) :
      P (wideAcceptedTable words bounds) ≤ P Set.univ)
  calc
    (event.card : ENNReal) *
        (P (wideAcceptedTable words bounds) *
          (1 / ∏ index : I, (bounds index : ENNReal))) ≤
        (event.card : ENNReal) *
          (1 * (1 / ∏ index : I, (bounds index : ENNReal))) := by
      gcongr
    _ = _ := by simp [div_eq_mul_inv]

end Cryptopals.NoisyTimingBudget
