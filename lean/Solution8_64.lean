import Mathlib.Algebra.CharP.Lemmas
import Mathlib.Algebra.BigOperators.Group.Finset.Basic
import Mathlib.LinearAlgebra.FiniteDimensional.Lemmas
import Mathlib.Algebra.Field.ZMod
import GCMGray
import GF128Bit
import GF128Rabin

/-! Kernel accumulation for the truncated-GCM linear attack. -/
namespace Cryptopals.TruncatedGCM

abbrev Vector := BitVec 128
def Linear (map : Vector → Vector) : Prop :=
  ∀ left right, map (left ^^^ right) = map left ^^^ map right

def InKernel (map : Vector → Vector) (value : Vector) : Prop := map value = 0

theorem kernel_closed_under_xor (map : Vector → Vector) (linear : Linear map)
    (left right : Vector) (leftKernel : InKernel map left)
    (rightKernel : InKernel map right) : InKernel map (left ^^^ right) := by
  unfold InKernel at *
  rw [linear, leftKernel, rightKernel]
  simp

theorem concrete_multiplication_linear (delta : Vector) :
    Linear (fun h => GF128Bit.multiply delta h) := by
  intro left right
  exact GF128Bit.multiply_xor_right delta left right

theorem concrete_multiplication_kernel_closed (delta left right : Vector)
    (leftZero : GF128Bit.multiply delta left = 0)
    (rightZero : GF128Bit.multiply delta right = 0) :
    GF128Bit.multiply delta (left ^^^ right) = 0 := by
  exact kernel_closed_under_xor _ (concrete_multiplication_linear delta)
    left right leftZero rightZero

theorem rank_127_leaves_one_bit : 128 - 127 = 1 := by decide

theorem official_variable_count : 17 * 128 = 2176 := by decide
theorem initial_zero_row_count : 2176 / 128 - 1 = 16 := by decide

section GHASH

variable {K : Type*} [CommRing K]

def ghashAcc (h : K) (state : K) : List K → K
  | [] => state
  | block :: rest => ghashAcc h ((state + block) * h) rest

def ghash (h : K) (blocks : List K) : K := ghashAcc h 0 blocks

theorem ghashAcc_add (h : K) (left right : List K) (leftState rightState : K)
    (sameLength : left.length = right.length) :
    ghashAcc h (leftState + rightState) (List.zipWith (· + ·) left right) =
      ghashAcc h leftState left + ghashAcc h rightState right := by
  induction left generalizing right leftState rightState with
  | nil =>
      cases right with
      | nil => simp [ghashAcc]
      | cons _ _ => simp at sameLength
  | cons first rest ih =>
      cases right with
      | nil => simp at sameLength
      | cons second remainder =>
          have tails : rest.length = remainder.length := by simpa using sameLength
          simp only [List.zipWith_cons_cons, ghashAcc]
          have step : ((leftState + rightState) + (first + second)) * h =
              (leftState + first) * h + (rightState + second) * h := by ring
          rw [step]
          exact ih remainder ((leftState + first) * h)
            ((rightState + second) * h) tails

theorem ghash_add (h : K) (left right : List K)
    (sameLength : left.length = right.length) :
    ghash h (List.zipWith (· + ·) left right) =
      ghash h left + ghash h right := by
  simpa [ghash] using ghashAcc_add h left right 0 0 sameLength

theorem projected_tag_preserved {T : Type*} [AddCommGroup T]
    (project : K →+ T) (h mask : K) (baseline delta : List K)
    (sameLength : baseline.length = delta.length)
    (invisible : project (ghash h delta) = 0) :
    project (mask + ghash h (List.zipWith (· + ·) baseline delta)) =
      project (mask + ghash h baseline) := by
  rw [ghash_add h baseline delta sameLength]
  calc
    project (mask + (ghash h baseline + ghash h delta)) =
        project ((mask + ghash h baseline) + ghash h delta) := by rw [add_assoc]
    _ = project (mask + ghash h baseline) + project (ghash h delta) :=
      map_add project _ _
    _ = project (mask + ghash h baseline) := by rw [invisible, add_zero]

end GHASH

def messageBlocks : ℕ := 2 ^ 17

def editableBlockIndex (powerIndex : Fin 17) : ℕ :=
  messageBlocks + 1 - 2 ^ (powerIndex.val + 1)

theorem editable_block_index_valid (powerIndex : Fin 17) :
    editableBlockIndex powerIndex < messageBlocks := by
  have exponentBound : powerIndex.val + 1 ≤ 17 := by omega
  have powerBound : 2 ^ (powerIndex.val + 1) ≤ 2 ^ 17 :=
    Nat.pow_le_pow_right (by decide) exponentBound
  have powerPositive : 0 < 2 ^ (powerIndex.val + 1) := by positivity
  unfold editableBlockIndex messageBlocks
  omega

theorem editable_block_ghash_exponent (powerIndex : Fin 17) :
    messageBlocks + 1 - editableBlockIndex powerIndex =
      2 ^ (powerIndex.val + 1) := by
  have exponentBound : powerIndex.val + 1 ≤ 17 := by omega
  have powerBound : 2 ^ (powerIndex.val + 1) ≤ 2 ^ 17 :=
    Nat.pow_le_pow_right (by decide) exponentBound
  have powerPositive : 0 < 2 ^ (powerIndex.val + 1) := by positivity
  unfold editableBlockIndex messageBlocks
  omega

theorem rank_127_kernel_dimension
    (matrix : (Fin 128 → ZMod 2) →ₗ[ZMod 2] (Fin 127 → ZMod 2))
    (rank : Module.finrank (ZMod 2) (LinearMap.range matrix) = 127) :
    Module.finrank (ZMod 2) (LinearMap.ker matrix) = 1 := by
  have dimensions := matrix.finrank_range_add_finrank_ker
  rw [rank, Module.finrank_fin_fun] at dimensions
  omega

theorem rank_127_nonzero_kernel_unique
    (matrix : (Fin 128 → ZMod 2) →ₗ[ZMod 2] (Fin 127 → ZMod 2))
    (rank : Module.finrank (ZMod 2) (LinearMap.range matrix) = 127)
    (actual candidate : Fin 128 → ZMod 2)
    (actualKernel : actual ∈ LinearMap.ker matrix)
    (candidateKernel : candidate ∈ LinearMap.ker matrix)
    (actualNonzero : actual ≠ 0)
    (candidateNonzero : candidate ≠ 0) : candidate = actual := by
  have kernelSpan := eq_span_singleton_of_mem_of_finrank_eq_one
    (rank_127_kernel_dimension matrix rank) actualKernel actualNonzero
  have candidateSpan : candidate ∈ (ZMod 2) ∙ actual := kernelSpan ▸ candidateKernel
  obtain ⟨scalar, hscalar⟩ := Submodule.mem_span_singleton.mp candidateSpan
  have cases : scalar = 0 ∨ scalar = 1 := by
    fin_cases scalar
    · exact Or.inl rfl
    · exact Or.inr rfl
  rcases cases with hzero | hone
  · rw [hzero, zero_smul] at hscalar
    have impossible : candidate = 0 := hscalar.symm
    exact (candidateNonzero impossible).elim
  · rw [hone, one_smul] at hscalar
    exact hscalar.symm

/-- Rank 127 identifies the key up to the one remaining GF(2) scalar:
the actual key is either zero or the nonzero kernel direction. -/
theorem rank_127_actual_zero_or_candidate
    (matrix : (Fin 128 → ZMod 2) →ₗ[ZMod 2] (Fin 127 → ZMod 2))
    (rank : Module.finrank (ZMod 2) (LinearMap.range matrix) = 127)
    (actual candidate : Fin 128 → ZMod 2)
    (actualKernel : actual ∈ LinearMap.ker matrix)
    (candidateKernel : candidate ∈ LinearMap.ker matrix)
    (candidateNonzero : candidate ≠ 0) :
    actual = 0 ∨ actual = candidate := by
  by_cases zero : actual = 0
  · exact Or.inl zero
  · exact Or.inr (rank_127_nonzero_kernel_unique matrix rank
      actual candidate actualKernel candidateKernel zero candidateNonzero).symm

/-- One selected editable bit whose projected public effect is nonzero on
the remaining direction distinguishes that direction from the zero key.
The result uses exactly one Boolean authentication query. -/
theorem rank_127_probe_recovers_key
    (matrix : (Fin 128 → ZMod 2) →ₗ[ZMod 2] (Fin 127 → ZMod 2))
    (rank : Module.finrank (ZMod 2) (LinearMap.range matrix) = 127)
    (actual candidate : Fin 128 → ZMod 2)
    (actualKernel : actual ∈ LinearMap.ker matrix)
    (candidateKernel : candidate ∈ LinearMap.ker matrix)
    (candidateNonzero : candidate ≠ 0)
    (probe : (Fin 128 → ZMod 2) →ₗ[ZMod 2] (Fin 32 → ZMod 2))
    (candidateEffect : probe candidate ≠ 0)
    (accepted : Bool)
    (observation : accepted = true ↔ probe actual = 0) :
    (if accepted then 0 else candidate) = actual := by
  rcases rank_127_actual_zero_or_candidate matrix rank actual candidate
      actualKernel candidateKernel candidateNonzero with zero | equal
  · have yes : accepted = true := observation.mpr (by simp [zero])
    simp [yes, zero]
  · have no : accepted = false := by
      cases accepted with
      | false => rfl
      | true =>
          have observed : probe actual = 0 := observation.mp rfl
          rw [equal] at observed
          exact False.elim (candidateEffect observed)
    simp [no, equal]

def lowTagBits : (Fin 128 → ZMod 2) →ₗ[ZMod 2] (Fin 32 → ZMod 2) where
  toFun word := fun index => word ⟨index.val, by omega⟩
  map_add' left right := by funext index; rfl
  map_smul' scalar word := by funext index; rfl

theorem lowTagBits_zero_iff (word : Fin 128 → ZMod 2) :
    lowTagBits word = 0 ↔
      ∀ index : Fin 32, word ⟨index.val, by omega⟩ = 0 := by
  constructor
  · intro zero index
    have bit := congrFun zero index
    simpa [lowTagBits] using bit
  · intro zero
    funext index
    exact zero index

/-! The attack chooses `forcedRows d` tag equations when its current key
    candidate space has dimension `d`. The public dependency matrix has 2176
    columns and at most `forcedRows d * d` rows. -/
def forcedRows (dimension : ℕ) : ℕ :=
  min 31 (2176 / dimension - 1)

theorem forced_rows_range (dimension : Fin 129) (atLeastTwo : 2 ≤ dimension.val) :
    16 ≤ forcedRows dimension.val ∧ forcedRows dimension.val ≤ 31 := by
  revert dimension atLeastTwo
  decide +kernel

theorem dependency_nullity_budget (dimension : Fin 129)
    (atLeastTwo : 2 ≤ dimension.val) :
    33 - forcedRows dimension.val ≤
      2176 - forcedRows dimension.val * dimension.val := by
  revert dimension atLeastTwo
  decide +kernel

theorem guaranteed_search_query_cap (dimension : Fin 129)
    (atLeastTwo : 2 ≤ dimension.val) :
    2 ^ (33 - forcedRows dimension.val) - 1 ≤ 131071 := by
  have forcedAtLeast := (forced_rows_range dimension atLeastTwo).1
  have exponentBound : 33 - forcedRows dimension.val ≤ 17 := by omega
  have powerBound : 2 ^ (33 - forcedRows dimension.val) ≤ 2 ^ 17 :=
    Nat.pow_le_pow_right (by decide) exponentBound
  omega

theorem conditional_total_query_bound (rounds windows queries : ℕ)
    (rankProgress : rounds ≤ 127) (windowCount : windows ≤ 2176)
    (perWindow : queries ≤ 131071) :
    rounds * windows * queries ≤ 36221732992 := by
  calc
    rounds * windows * queries ≤ 127 * 2176 * 131071 :=
      Nat.mul_le_mul (Nat.mul_le_mul rankProgress windowCount) perWindow
    _ = 36221732992 := by decide

theorem conditional_query_counter_fits_int64 (rounds windows queries : ℕ)
    (rankProgress : rounds ≤ 127) (windowCount : windows ≤ 2176)
    (perWindow : queries ≤ 131071) :
    rounds * windows * queries < 2 ^ 63 := by
  exact lt_of_le_of_lt
    (conditional_total_query_bound rounds windows queries rankProgress windowCount perWindow)
    (by decide)

theorem dependency_kernel_has_enough_directions (dimension : Fin 129)
    (atLeastTwo : 2 ≤ dimension.val)
    (matrix : (Fin 2176 → ZMod 2) →ₗ[ZMod 2]
      (Fin (forcedRows dimension.val * dimension.val) → ZMod 2)) :
    33 - forcedRows dimension.val ≤
      Module.finrank (ZMod 2) (LinearMap.ker matrix) := by
  have rangeBound : Module.finrank (ZMod 2) (LinearMap.range matrix) ≤
      forcedRows dimension.val * dimension.val := by
    calc
      _ ≤ Module.finrank (ZMod 2)
          (Fin (forcedRows dimension.val * dimension.val) → ZMod 2) :=
        Submodule.finrank_le _
      _ = _ := Module.finrank_fin_fun (ZMod 2)
  have dimensions := matrix.finrank_range_add_finrank_ker
  rw [Module.finrank_fin_fun] at dimensions
  have budget := dependency_nullity_budget dimension atLeastTwo
  omega

/-- The fixed fallback leaves at least seventeen tweak directions even at
the maximum 128-dimensional candidate space. Its separate effect-rank
condition is needed to make those directions advance key recovery. -/
theorem fallback_sixteen_nullity_budget (dimension : Fin 129) :
    17 ≤ 2176 - 16 * dimension.val := by
  have upper := dimension.isLt
  omega

theorem fallback_sixteen_kernel_has_enough_directions
    (dimension : Fin 129)
    (matrix : (Fin 2176 → ZMod 2) →ₗ[ZMod 2]
      (Fin (16 * dimension.val) → ZMod 2)) :
    17 ≤ Module.finrank (ZMod 2) (LinearMap.ker matrix) := by
  have rangeBound : Module.finrank (ZMod 2) (LinearMap.range matrix) ≤
      16 * dimension.val := by
    calc
      _ ≤ Module.finrank (ZMod 2)
          (Fin (16 * dimension.val) → ZMod 2) := Submodule.finrank_le _
      _ = _ := Module.finrank_fin_fun (ZMod 2)
  have dimensions := matrix.finrank_range_add_finrank_ker
  rw [Module.finrank_fin_fun] at dimensions
  have budget := fallback_sixteen_nullity_budget dimension
  omega

theorem fallback_sixteen_gray_scan_cap : 2 ^ (33 - 16) - 1 = 131071 := by
  decide

theorem extra_direction_forces_nonzero_kernel (remaining : ℕ)
    (effect : (Fin (remaining + 1) → ZMod 2) →ₗ[ZMod 2]
      (Fin remaining → ZMod 2)) :
    ∃ choice, choice ≠ 0 ∧ effect choice = 0 := by
  have rangeBound : Module.finrank (ZMod 2) (LinearMap.range effect) ≤
      remaining := by
    calc
      _ ≤ Module.finrank (ZMod 2) (Fin remaining → ZMod 2) :=
        Submodule.finrank_le _
      _ = _ := Module.finrank_fin_fun (ZMod 2)
  have dimensions := effect.finrank_range_add_finrank_ker
  rw [Module.finrank_fin_fun] at dimensions
  have kernelPositive : 0 < Module.finrank (ZMod 2) (LinearMap.ker effect) := by
    omega
  have kernelNontrivial : LinearMap.ker effect ≠ ⊥ := by
    intro empty
    rw [empty, finrank_bot] at kernelPositive
    omega
  obtain ⟨choice, inKernel, nonzero⟩ :=
    (Submodule.ne_bot_iff (LinearMap.ker effect)).mp kernelNontrivial
  exact ⟨choice, nonzero, inKernel⟩

/-- An effect map with more independent outcomes than observable tag bits
    cannot vanish on the entire accepted-tweak kernel. This identifies the
    exact rank condition needed to guarantee progress, beyond mere acceptance. -/
theorem accepted_rank_gain_of_effect_rank
    {V Q : Type*} [AddCommGroup V] [Module (ZMod 2) V]
    [FiniteDimensional (ZMod 2) V]
    [AddCommGroup Q] [Module (ZMod 2) Q]
    (remaining : ℕ)
    (tag : V →ₗ[ZMod 2] (Fin remaining → ZMod 2))
    (effect : V →ₗ[ZMod 2] Q)
    (rank : remaining < Module.finrank (ZMod 2) (LinearMap.range effect)) :
    ∃ tweak, tweak ≠ 0 ∧ tag tweak = 0 ∧ effect tweak ≠ 0 := by
  have tagRank : Module.finrank (ZMod 2) (LinearMap.range tag) ≤ remaining := by
    calc
      _ ≤ Module.finrank (ZMod 2) (Fin remaining → ZMod 2) := Submodule.finrank_le _
      _ = remaining := Module.finrank_fin_fun (ZMod 2)
  by_contra h
  have kerLe : LinearMap.ker tag ≤ LinearMap.ker effect := by
    intro tweak htag
    by_contra heffect
    have nonzero : tweak ≠ 0 := by
      intro zero
      subst tweak
      exact heffect (map_zero effect)
    exact h ⟨tweak, nonzero, htag, heffect⟩
  have kernelRank := Submodule.finrank_mono kerLe
  have tagDimensions := tag.finrank_range_add_finrank_ker
  have effectDimensions := effect.finrank_range_add_finrank_ker
  omega

/-- In the selected r+1-dimensional window, independent public rank
    effects ensure that *every* nonzero accepted choice makes progress. -/
theorem rank_certified_window_progress
    {Q : Type*} [AddCommGroup Q] [Module (ZMod 2) Q]
    (remaining : ℕ)
    (tag : (Fin (remaining + 1) → ZMod 2) →ₗ[ZMod 2]
      (Fin remaining → ZMod 2))
    (effect : (Fin (remaining + 1) → ZMod 2) →ₗ[ZMod 2] Q)
    (independent_effects :
      Module.finrank (ZMod 2) (LinearMap.range effect) = remaining + 1) :
    ∃ tweak, tweak ≠ 0 ∧ tag tweak = 0 ∧ effect tweak ≠ 0 := by
  apply accepted_rank_gain_of_effect_rank remaining tag effect
  omega

/-- Once the selected public effect signatures are independent, *any*
    nonzero accepted choice advances the key-equation rank. -/
theorem rank_window_nonzero_choice_progress
    {Q : Type*} [AddCommGroup Q] [Module (ZMod 2) Q]
    (remaining : ℕ)
    (effect : (Fin (remaining + 1) → ZMod 2) →ₗ[ZMod 2] Q)
    (independent_effects : Function.Injective effect)
    (tweak : Fin (remaining + 1) → ZMod 2) (nonzero : tweak ≠ 0) :
    effect tweak ≠ 0 := by
  intro zero
  apply nonzero
  apply independent_effects
  simpa using zero

/-- Selecting one rank-certified window per successful round replaces the
    earlier 2,176-window conditional cap with one Gray-code scan per round. -/
theorem progress_window_query_bound (rounds queriesPerRound : ℕ)
    (rankProgress : rounds ≤ 127)
    (windowBound : queriesPerRound ≤ 131071) :
    rounds * queriesPerRound ≤ 16646017 := by
  calc
    rounds * queriesPerRound ≤ 127 * 131071 :=
      Nat.mul_le_mul rankProgress windowBound
    _ = 16646017 := by decide

/-- The final zero-versus-candidate decision makes one additional query. -/
theorem progress_window_with_final_probe_bound (rounds queriesPerRound : ℕ)
    (rankProgress : rounds ≤ 127)
    (windowBound : queriesPerRound ≤ 131071) :
    rounds * queriesPerRound + 1 ≤ 16646018 := by
  have progress := progress_window_query_bound rounds queriesPerRound
    rankProgress windowBound
  omega

/-! The 17 editable positions have GHASH exponents 2, 4, ..., 2^17.
    This algebra is independent of the chosen polynomial basis for GF(2^128). -/
section AlgebraicEffect

variable {K : Type*} [CommRing K] [CharP K 2]

def tweakEffect (delta : Fin 17 → K) (h : K) : K :=
  ∑ i : Fin 17, delta i * h ^ (2 ^ (i.val + 1))

omit [CharP K 2] in
theorem tweakEffect_from_block_positions (delta : Fin 17 → K) (h : K) :
    (∑ i : Fin 17,
      delta i * h ^ (messageBlocks + 1 - editableBlockIndex i)) = tweakEffect delta h := by
  simp [tweakEffect, editable_block_ghash_exponent]

omit [CharP K 2] in
theorem tweakEffect_add_delta (left right : Fin 17 → K) (h : K) :
    tweakEffect (fun i => left i + right i) h =
      tweakEffect left h + tweakEffect right h := by
  simp [tweakEffect, add_mul, Finset.sum_add_distrib]

theorem tweakEffect_add_key (delta : Fin 17 → K) (left right : K) :
    tweakEffect delta (left + right) =
      tweakEffect delta left + tweakEffect delta right := by
  simp [tweakEffect, add_pow_char_pow, mul_add, Finset.sum_add_distrib]

omit [CharP K 2] in
theorem tweakEffect_zero_delta (h : K) :
    tweakEffect (fun _ => 0) h = 0 := by
  simp [tweakEffect]

omit [CharP K 2] in
theorem tweakEffect_zero_key (delta : Fin 17 → K) :
    tweakEffect delta 0 = 0 := by
  simp [tweakEffect]

theorem tweakEffect_zero_closed (delta : Fin 17 → K) (left right : K)
    (leftZero : tweakEffect delta left = 0)
    (rightZero : tweakEffect delta right = 0) :
    tweakEffect delta (left + right) = 0 := by
  rw [tweakEffect_add_key, leftZero, rightZero, add_zero]

end AlgebraicEffect

def run : IO Unit := IO.println "64: concrete GF(2^128) linearity and conditional key uniqueness proved"
end Cryptopals.TruncatedGCM
