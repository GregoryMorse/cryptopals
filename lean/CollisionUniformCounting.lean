import CollisionProbabilityBudget
import Mathlib.Data.Finset.Prod

set_option autoImplicit false
set_option Elab.async false

namespace Cryptopals.CollisionUniformCounting

/-- Restrict each coordinate to the complement of the target set. -/
noncomputable def avoidingEquiv (population trials : Nat) (good : Finset (Fin population)) :
    {draw : Fin trials → Fin population // ∀ index, draw index ∉ good} ≃
      (Fin trials → {symbol : Fin population // symbol ∉ good}) := by
  classical
  exact {
    toFun := fun draw index => ⟨draw.val index, draw.property index⟩
    invFun := fun draw => ⟨fun index => (draw index).val, fun index => (draw index).property⟩
    left_inv := fun _ => rfl
    right_inv := fun _ => rfl }

theorem complement_count (population : Nat) (good : Finset (Fin population)) :
    Fintype.card {symbol : Fin population // symbol ∉ good} = population - good.card := by
  classical
  simp

/-- Exact failure count for IID uniform coordinates; no population estimate. -/
theorem avoidance_count (population trials : Nat) (good : Finset (Fin population)) :
    Fintype.card {draw : Fin trials → Fin population // ∀ index, draw index ∉ good} =
      (population - good.card) ^ trials := by
  classical
  rw [Fintype.card_congr (avoidingEquiv population trials good)]
  simp

/-- Delete the right coordinate and fill it with the left coordinate. -/
noncomputable def agreementEquiv (population trials : Nat) (left right : Fin trials)
    (different : left ≠ right) :
    {draw : Fin trials → Fin population // draw left = draw right} ≃
      ({index : Fin trials // index ≠ right} → Fin population) := by
  classical
  exact {
    toFun := fun draw index => draw.val index.val
    invFun := fun values => ⟨fun index =>
      if same : index = right then values ⟨left, different⟩ else values ⟨index, same⟩,
      by simp [different]⟩
    left_inv := by
      intro draw
      apply Subtype.ext
      funext index
      by_cases same : index = right
      · subst index
        simpa using draw.property
      · simp [same]
    right_inv := by
      intro values
      funext index
      simp [index.property] }

theorem deleted_coordinate_count (trials : Nat) (right : Fin trials) :
    Fintype.card {index : Fin trials // index ≠ right} = trials - 1 := by
  classical
  simp

theorem agreement_count (population trials : Nat) (left right : Fin trials)
    (different : left ≠ right) :
    Fintype.card {draw : Fin trials → Fin population // draw left = draw right} =
      population ^ (trials - 1) := by
  classical
  rw [Fintype.card_congr (agreementEquiv population trials left right different)]
  simp

noncomputable def repeated (population trials : Nat) : Finset (Fin trials → Fin population) := by
  classical
  exact Finset.univ.filter (fun draw => ¬Function.Injective draw)

theorem repeated_count_bound (population trials : Nat) :
    (repeated population trials).card ≤ trials * (trials - 1) * population ^ (trials - 1) := by
  classical
  let pairs := (Finset.univ : Finset (Fin trials)).offDiag
  let fiber := fun pair : Fin trials × Fin trials =>
    (Finset.univ : Finset (Fin trials → Fin population)).filter (fun draw => draw pair.1 = draw pair.2)
  have covered : repeated population trials ⊆ pairs.biUnion fiber := by
    intro draw membership
    have bad : ¬Function.Injective draw := (Finset.mem_filter.mp membership).2
    obtain ⟨left, right, equal, different⟩ : ∃ left right, draw left = draw right ∧ left ≠ right := by
      by_contra absent
      apply bad
      intro left right equal
      by_contra different
      exact absent ⟨left, right, equal, different⟩
    exact Finset.mem_biUnion.mpr ⟨(left, right), by simp [pairs, different], by simp [fiber, equal]⟩
  have each : ∀ pair ∈ pairs, (fiber pair).card = population ^ (trials - 1) := by
    intro pair membership
    have different : pair.1 ≠ pair.2 := (Finset.mem_offDiag.mp membership).2.2
    simpa [fiber, Fintype.card_subtype] using agreement_count population trials pair.1 pair.2 different
  calc
    _ ≤ (pairs.biUnion fiber).card := Finset.card_le_card covered
    _ ≤ ∑ pair ∈ pairs, (fiber pair).card := Finset.card_biUnion_le
    _ = ∑ _pair ∈ pairs, population ^ (trials - 1) := Finset.sum_congr rfl each
    _ = pairs.card * population ^ (trials - 1) := by simp
    _ = _ := by simp [pairs, Finset.offDiag_card, Nat.mul_sub_left_distrib]

noncomputable def productEventEquiv (Left Right : Type) (event : Left → Right → Prop) :
    {pair : Left × Right // event pair.1 pair.2} ≃
      (Σ left : Left, {right : Right // event left right}) := {
  toFun := fun pair => ⟨pair.val.1, ⟨pair.val.2, pair.property⟩⟩
  invFun := fun pair => ⟨(pair.1, pair.2.val), pair.2.property⟩
  left_inv := fun _ => rfl
  right_inv := fun _ => rfl }

theorem product_event_count (Left Right : Type) [Fintype Left] [Fintype Right]
    (event : Left → Right → Prop)
    [Fintype {pair : Left × Right // event pair.1 pair.2}]
    [∀ left, Fintype {right : Right // event left right}] :
    Fintype.card {pair : Left × Right // event pair.1 pair.2} =
      ∑ left : Left, Fintype.card {right : Right // event left right} := by
  classical
  rw [Fintype.card_congr (productEventEquiv Left Right event)]
  exact Fintype.card_sigma

theorem separated_right_count (population leftTrials rightTrials : Nat)
    (left : Fin leftTrials → Fin population) :
    Fintype.card {right : Fin rightTrials → Fin population //
      ∀ leftIndex rightIndex, left leftIndex ≠ right rightIndex} =
      (population - ((Finset.univ : Finset (Fin leftTrials)).image left).card) ^ rightTrials := by
  classical
  have predicate : (fun right : Fin rightTrials → Fin population =>
      ∀ index, right index ∉ (Finset.univ : Finset (Fin leftTrials)).image left) =
      (fun right => ∀ leftIndex rightIndex, left leftIndex ≠ right rightIndex) := by
    funext right
    apply propext
    constructor
    · intro avoids leftIndex rightIndex equal
      exact avoids rightIndex (Finset.mem_image.mpr ⟨leftIndex, Finset.mem_univ _, equal⟩)
    · intro separate rightIndex membership
      obtain ⟨leftIndex, _, equal⟩ := Finset.mem_image.mp membership
      exact separate leftIndex rightIndex equal
  have same := Fintype.card_congr (Equiv.subtypeEquivRight (fun right => propext_iff.mp (congrFun predicate right)))
  exact same.symm.trans (avoidance_count population rightTrials _)

/-- Count the whole cross-exhaustion event on the displayed uniform product
space. The first term covers a repeated left output; the second covers
avoidance of all distinct left outputs. -/
theorem cross_exhaustion_count_bound (population leftTrials rightTrials : Nat) :
    Fintype.card {draw : (Fin leftTrials → Fin population) × (Fin rightTrials → Fin population) //
      ∀ leftIndex rightIndex, draw.1 leftIndex ≠ draw.2 rightIndex} ≤
      leftTrials * (leftTrials - 1) * population ^ (leftTrials - 1) * population ^ rightTrials +
      population ^ leftTrials * (population - leftTrials) ^ rightTrials := by
  classical
  rw [product_event_count (Fin leftTrials → Fin population) (Fin rightTrials → Fin population)
    (fun left right => ∀ leftIndex rightIndex, left leftIndex ≠ right rightIndex)]
  have each : ∀ left : Fin leftTrials → Fin population,
      Fintype.card {right : Fin rightTrials → Fin population //
        ∀ leftIndex rightIndex, left leftIndex ≠ right rightIndex} ≤
      (if Function.Injective left then 0 else population ^ rightTrials) +
        (population - leftTrials) ^ rightTrials := by
    intro left
    by_cases injective : Function.Injective left
    · rw [separated_right_count]
      simp [injective, Finset.card_image_of_injective _ injective]
    · have bound := Fintype.card_subtype_le
        (fun right : Fin rightTrials → Fin population => ∀ leftIndex rightIndex, left leftIndex ≠ right rightIndex)
      simp only [Fintype.card_fun, Fintype.card_fin] at bound
      simpa only [ite_eq_right injective] using bound.trans (Nat.le_add_right _ _)
  calc
    _ ≤ ∑ left : Fin leftTrials → Fin population,
        ((if Function.Injective left then 0 else population ^ rightTrials) +
          (population - leftTrials) ^ rightTrials) := Finset.sum_le_sum fun left _ => each left
    _ = (repeated population leftTrials).card * population ^ rightTrials +
        population ^ leftTrials * (population - leftTrials) ^ rightTrials := by
      simp [Finset.sum_add_distrib, Finset.sum_ite, repeated]
    _ ≤ _ := Nat.add_le_add_right (Nat.mul_le_mul_right _ (repeated_count_bound population leftTrials)) _

/-- Scale away the denominator without approximating any real logarithm. -/
theorem cross_exhaustion_scaled_bound (population leftTrials rightTrials : Nat)
    (positiveLeft : 0 < leftTrials)
    (rightTail : population * (population - leftTrials) ^ rightTrials ≤ population ^ rightTrials) :
    population * Fintype.card {draw : (Fin leftTrials → Fin population) × (Fin rightTrials → Fin population) //
      ∀ leftIndex rightIndex, draw.1 leftIndex ≠ draw.2 rightIndex} ≤
      (leftTrials * (leftTrials - 1) + 1) * population ^ (leftTrials + rightTrials) := by
  classical
  have restore : population * population ^ (leftTrials - 1) = population ^ leftTrials := by
    rw [← Nat.pow_succ']
    congr 1
    omega
  calc
    _ ≤ population * (leftTrials * (leftTrials - 1) * population ^ (leftTrials - 1) * population ^ rightTrials +
        population ^ leftTrials * (population - leftTrials) ^ rightTrials) :=
      Nat.mul_le_mul_left _ (cross_exhaustion_count_bound population leftTrials rightTrials)
    _ = leftTrials * (leftTrials - 1) * (population * population ^ (leftTrials - 1)) * population ^ rightTrials +
        population ^ leftTrials * (population * (population - leftTrials) ^ rightTrials) := by
      rw [Nat.mul_add]
      congr 1 <;> ac_rfl
    _ = leftTrials * (leftTrials - 1) * population ^ leftTrials * population ^ rightTrials +
        population ^ leftTrials * (population * (population - leftTrials) ^ rightTrials) := by rw [restore]
    _ ≤ leftTrials * (leftTrials - 1) * population ^ leftTrials * population ^ rightTrials +
        population ^ leftTrials * population ^ rightTrials :=
      Nat.add_le_add_left (Nat.mul_le_mul_left _ rightTail) _
    _ = _ := by simp only [Nat.pow_add, Nat.add_mul, Nat.one_mul, Nat.mul_assoc]

theorem source_right_tail (population : Nat) (sourceSize : population = 65536) :
    population * (population - 16) ^ population ≤ population ^ population := by
  have half := CollisionProbabilityBudget.good_choice_block_halves population 16 4096 (by omega) (by decide) (by omega)
  have repeated : 2 ^ 16 * (population - 16) ^ (4096 * 16) ≤ population ^ (4096 * 16) := by
    simpa only [Nat.mul_pow, ← Nat.pow_mul] using Nat.pow_le_pow_left half 16
  have power : (2 : Nat) ^ 16 = population := by omega
  have product : 4096 * 16 = population := by omega
  simpa only [power, product] using repeated

theorem source_cross_exhaustion_scaled (population : Nat) (sourceSize : population = 65536) :
    population * Fintype.card {draw : (Fin 16 → Fin population) × (Fin population → Fin population) //
      ∀ leftIndex rightIndex, draw.1 leftIndex ≠ draw.2 rightIndex} ≤
      241 * population ^ (16 + population) := by
  exact cross_exhaustion_scaled_bound population 16 population (by decide) (source_right_tail population sourceSize)

/-- Split a full left stream into its tested prefix and independent unused
suffix. This proves the uniform restriction law by a finite bijection. -/
noncomputable def prefixFailureEquiv (population prefixTrials suffix rightTrials : Nat) :
    {draw : (Fin (prefixTrials + suffix) → Fin population) × (Fin rightTrials → Fin population) //
      ∀ leftIndex : Fin prefixTrials, ∀ rightIndex, draw.1 (Fin.castAdd suffix leftIndex) ≠ draw.2 rightIndex} ≃
      {draw : (Fin prefixTrials → Fin population) × (Fin rightTrials → Fin population) //
        ∀ leftIndex rightIndex, draw.1 leftIndex ≠ draw.2 rightIndex} ×
      (Fin suffix → Fin population) := by
  classical
  exact {
    toFun := fun draw => (⟨(fun index => draw.val.1 (Fin.castAdd suffix index), draw.val.2), draw.property⟩,
      fun index => draw.val.1 (Fin.natAdd prefixTrials index))
    invFun := fun parts => ⟨(Fin.addCases parts.1.val.1 parts.2, parts.1.val.2), by
      intro leftIndex rightIndex
      simpa using parts.1.property leftIndex rightIndex⟩
    left_inv := by
      intro draw
      apply Subtype.ext
      apply Prod.ext
      · funext index
        exact Fin.addCases (fun index => by simp) (fun index => by simp) index
      · rfl
    right_inv := by
      intro parts
      apply Prod.ext
      · apply Subtype.ext
        apply Prod.ext
        · funext index; simp
        · rfl
      · funext index; simp }

theorem prefix_failure_count (population prefixTrials suffix rightTrials : Nat) :
    Fintype.card {draw : (Fin (prefixTrials + suffix) → Fin population) × (Fin rightTrials → Fin population) //
      ∀ leftIndex : Fin prefixTrials, ∀ rightIndex, draw.1 (Fin.castAdd suffix leftIndex) ≠ draw.2 rightIndex} =
      Fintype.card {draw : (Fin prefixTrials → Fin population) × (Fin rightTrials → Fin population) //
        ∀ leftIndex rightIndex, draw.1 leftIndex ≠ draw.2 rightIndex} * population ^ suffix := by
  classical
  rw [Fintype.card_congr (prefixFailureEquiv population prefixTrials suffix rightTrials)]
  simp

theorem full_cross_exhaustion_scaled (population prefixTrials suffix rightTrials coefficient : Nat)
    (prefixBound : population * Fintype.card {draw : (Fin prefixTrials → Fin population) × (Fin rightTrials → Fin population) //
      ∀ leftIndex rightIndex, draw.1 leftIndex ≠ draw.2 rightIndex} ≤ coefficient * population ^ (prefixTrials + rightTrials)) :
    population * Fintype.card {draw : (Fin (prefixTrials + suffix) → Fin population) × (Fin rightTrials → Fin population) //
      ∀ leftIndex rightIndex, draw.1 leftIndex ≠ draw.2 rightIndex} ≤
      coefficient * population ^ (prefixTrials + suffix + rightTrials) := by
  classical
  have restrict := Fintype.card_subtype_mono
    (fun draw : (Fin (prefixTrials + suffix) → Fin population) × (Fin rightTrials → Fin population) =>
      ∀ leftIndex rightIndex, draw.1 leftIndex ≠ draw.2 rightIndex)
    (fun draw => ∀ leftIndex : Fin prefixTrials, ∀ rightIndex, draw.1 (Fin.castAdd suffix leftIndex) ≠ draw.2 rightIndex)
    (fun _ separate leftIndex rightIndex => separate (Fin.castAdd suffix leftIndex) rightIndex)
  calc
    _ ≤ population * Fintype.card {draw : (Fin (prefixTrials + suffix) → Fin population) × (Fin rightTrials → Fin population) //
        ∀ leftIndex : Fin prefixTrials, ∀ rightIndex, draw.1 (Fin.castAdd suffix leftIndex) ≠ draw.2 rightIndex} :=
      Nat.mul_le_mul_left _ restrict
    _ = (population * Fintype.card {draw : (Fin prefixTrials → Fin population) × (Fin rightTrials → Fin population) //
        ∀ leftIndex rightIndex, draw.1 leftIndex ≠ draw.2 rightIndex}) * population ^ suffix := by
      rw [prefix_failure_count, Nat.mul_assoc]
    _ ≤ (coefficient * population ^ (prefixTrials + rightTrials)) * population ^ suffix := Nat.mul_le_mul_right _ prefixBound
    _ = _ := by rw [Nat.mul_assoc, ← Nat.pow_add, Nat.add_right_comm prefixTrials rightTrials suffix]

theorem source_full_cross_exhaustion_scaled (population suffix : Nat) (sourceSize : population = 65536) :
    population * Fintype.card {draw : (Fin (16 + suffix) → Fin population) × (Fin population → Fin population) //
      ∀ leftIndex rightIndex, draw.1 leftIndex ≠ draw.2 rightIndex} ≤
      241 * population ^ (16 + suffix + population) :=
  full_cross_exhaustion_scaled population 16 suffix population 241 (source_cross_exhaustion_scaled population sourceSize)

noncomputable def reindexCrossFailure (population oldWidth newWidth rightWidth : Nat)
    (rename : Fin oldWidth ≃ Fin newWidth) :
    {draw : (Fin oldWidth → Fin population) × (Fin rightWidth → Fin population) //
      ∀ leftIndex rightIndex, draw.1 leftIndex ≠ draw.2 rightIndex} ≃
    {draw : (Fin newWidth → Fin population) × (Fin rightWidth → Fin population) //
      ∀ leftIndex rightIndex, draw.1 leftIndex ≠ draw.2 rightIndex} := {
  toFun := fun draw => ⟨(fun index => draw.val.1 (rename.symm index), draw.val.2),
    fun leftIndex rightIndex => draw.property (rename.symm leftIndex) rightIndex⟩
  invFun := fun draw => ⟨(fun index => draw.val.1 (rename index), draw.val.2),
    fun leftIndex rightIndex => draw.property (rename leftIndex) rightIndex⟩
  left_inv := by
    intro draw
    apply Subtype.ext
    apply Prod.ext
    · funext index; simp
    · rfl
  right_inv := by
    intro draw
    apply Subtype.ext
    apply Prod.ext
    · funext index; simp
    · rfl }

theorem source_square_exhaustion_scaled (population : Nat) (sourceSize : population = 65536) :
    population * Fintype.card {draw : (Fin population → Fin population) × (Fin population → Fin population) //
      ∀ leftIndex rightIndex, draw.1 leftIndex ≠ draw.2 rightIndex} ≤
      241 * population ^ (population + population) := by
  have split : 16 + (population - 16) = population := by omega
  have bound := source_full_cross_exhaustion_scaled population (population - 16) sourceSize
  have same := Fintype.card_congr (reindexCrossFailure population _ population population (finCongr split))
  rw [same] at bound
  simpa only [split] using bound

end Cryptopals.CollisionUniformCounting
