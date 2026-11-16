import GCM64OptimizedSelection
import HighestPivotOutput

set_option autoImplicit false
set_option maxRecDepth 10000
set_option maxHeartbeats 1000000
set_option exponentiation.threshold 4096

/-! The optimized scan uses validated public windows and appends only the
unforced suffix rows, exactly retaining their field/kernel interpretation. -/
namespace Cryptopals.GCM64OptimizedController

open GF128Rabin GCMLengthExtension GCM64CandidateBasis GCM64ControllerRows
open GCM64RankRefinement GCM64TerminalReadout GCM64PackedGrayWindow
open GCM64CandidateEffect GCM64PackedDependency GCM64OptimizedSelection
open GCM64RrefNullspace GCM64PackedSignatureSpan

def emitted {rows : List Nat} (window : Window rows) (index : Nat) : Nat :=
  GCM64VariableWindow.emitted (basis window) index

theorem emitted_bound {rows : List Nat} (window : Window rows) (index : Nat) : emitted window index < 2 ^ 2176 :=
  GCM64VariableWindow.emitted_bounded (basis window) (fun choice => (window.valid.2.1 choice).2) index

theorem actual_forced {rows : List Nat} (window : Window rows) (actual : GF128Bit.Word)
    (retained : wordToField actual ∈ LinearMap.ker (equations rows)) (index : Nat)
    (inside : index < 2 ^ window.proposal.entries.length) (output : Fin (forced window.proposal.level)) :
    keyEffect (emitted window index) (wordToField actual) (low window.proposal.level output) = 0 := by
  rw [key_effect_word]
  apply GCM64SourceProgress.wordEffect_zero_on_candidate_span _ (vectors rows) actual _
    (actual_in_span rows actual retained)
  intro candidate
  have zero := (packed_zero_iff _ _).mp (prefix_emitted window index inside)
    (finProdFinEquiv (output, candidate))
  simp only [prefixRows, Equiv.symm_apply_apply] at zero
  have effect := dot_effect (emitted window index) (emitted_bound window index)
    (vectors rows candidate) (low window.proposal.level output)
  have fieldZero := effect.symm.trans zero
  simpa only [key_effect_word] using fieldZero

def tag {rows : List Nat} (window : Window rows) (actual : GF128Bit.Word) :
    BitVec 2176 → BitVec (remaining window.proposal.level) :=
  packedRows (fun output => candidateEquation (high window.proposal.level output) actual.toNat)

theorem tag_zero_iff {rows : List Nat} (window : Window rows) (actual : GF128Bit.Word)
    (value : Nat) (bounded : value < 2 ^ 2176) :
    tag window actual (BitVec.ofNat 2176 value) = 0 ↔
      ∀ output, keyEffect value (wordToField actual) (high window.proposal.level output) = 0 := by
  rw [tag, packed_zero_iff]
  simp_rw [dot_effect value bounded actual]

theorem full_zero_iff_tag {rows : List Nat} (window : Window rows) (actual : GF128Bit.Word)
    (retained : wordToField actual ∈ LinearMap.ker (equations rows)) (index : Nat)
    (inside : index < 2 ^ window.proposal.entries.length) :
    keyEffect (emitted window index) (wordToField actual) = 0 ↔
      tag window actual (BitVec.ofNat 2176 (emitted window index)) = 0 := by
  rw [tag_zero_iff window actual _ (emitted_bound window index)]
  constructor
  · intro zero output
    exact congrFun zero (high window.proposal.level output)
  · intro suffix
    funext output
    change keyEffect (emitted window index) (wordToField actual) output = 0
    by_cases before : output.val < forced window.proposal.level
    · have same : low window.proposal.level ⟨output.val, before⟩ = output := rfl
      simpa only [same] using actual_forced window actual retained index inside ⟨output.val, before⟩
    · have after : output.val - forced window.proposal.level < remaining window.proposal.level := by
        have := profile_bounds window.proposal.level
        have := output.isLt
        omega
      have same : high window.proposal.level ⟨output.val - forced window.proposal.level, after⟩ = output :=
        Fin.ext (by dsimp [high]; omega)
      simpa only [same] using suffix ⟨output.val - forced window.proposal.level, after⟩

theorem emitted_signature {rows : List Nat} (window : Window rows) (index : Nat)
    (positive : 0 < index) (inside : index < 2 ^ window.proposal.entries.length) :
    signature rows window.proposal.level (BitVec.ofNat 2176 (emitted window index)) ≠ 0 :=
  GCM64VariableWindow.positive_emitted_signature (window_width window).2 (basis window)
    (signature rows window.proposal.level) (packedRows_xor _) (packedRows_zero _)
    (validated_independent window) index positive inside

theorem emitted_nonzero {rows : List Nat} (window : Window rows) (index : Nat)
    (positive : 0 < index) (inside : index < 2 ^ window.proposal.entries.length) : emitted window index ≠ 0 := by
  intro zero
  have detected := emitted_signature window index positive inside
  rw [zero] at detected
  exact detected (packedRows_zero _)

noncomputable def suffixEffect (level : Level) (value : Nat) :
    GCMField →ₗ[ZMod 2] (Fin (remaining level) → ZMod 2) :=
  LinearMap.pi (fun output => (LinearMap.proj (high level output)).comp (keyEffect value))

def appendSuffix (rows : List Nat) (level : Level) (value : Nat) : List Nat :=
  rows ++ List.ofFn (fun output : Fin (remaining level) =>
    assembledRow (selectedBitsFromTweak value) (high level output))

theorem suffix_kernel (rows : List Nat) (level : Level) (value : Nat) :
    LinearMap.ker (equations (appendSuffix rows level value)) =
      LinearMap.ker ((equations rows).prod (suffixEffect level value)) := by
  ext actual
  rw [combined_kernel]
  change equations (appendSuffix rows level value) actual = 0 ↔ equations rows actual = 0 ∧ suffixEffect level value actual = 0
  rw [equations_zero_iff, equations_zero_iff]
  constructor
  · intro zero
    refine ⟨fun row member => zero row (List.mem_append_left _ member), ?_⟩
    funext output
    exact (assembled_row_effect value actual (high level output)).symm.trans
      (zero _ (List.mem_append_right _ (List.mem_ofFn.mpr ⟨output, rfl⟩)))
  · rintro ⟨old, extra⟩ row member
    rcases List.mem_append.mp member with before | added
    · exact old row before
    · obtain ⟨output, rfl⟩ := List.mem_ofFn.mp added
      exact (assembled_row_effect value actual (high level output)).trans (congrFun extra output)

theorem signature_detects_suffix {rows : List Nat} (window : Window rows) (value : Nat)
    (bounded : value < 2 ^ 2176)
    (nonzero : signature rows window.proposal.level (BitVec.ofNat 2176 value) ≠ 0) :
    ∃ candidate, suffixEffect window.proposal.level value (wordToField (vectors rows candidate)) ≠ 0 := by
  obtain ⟨output, one⟩ := packedRows_nonzero_has_row (suffixRows rows window.proposal.level) _ nonzero
  let pair := finProdFinEquiv.symm output
  have position : output = finProdFinEquiv pair := (finProdFinEquiv.apply_symm_apply output).symm
  rw [position] at one
  simp only [suffixRows, Equiv.symm_apply_apply] at one
  refine ⟨pair.2, ?_⟩
  intro zero
  have cell := congrFun zero pair.1
  have effect := dot_effect value bounded (vectors rows pair.2) (high window.proposal.level pair.1)
  have detected := effect.symm.trans one
  exact one_ne_zero (detected.symm.trans cell)

theorem suffix_count_decreases {rows : List Nat} (window : Window rows) (index : Nat)
    (positive : 0 < index) (inside : index < 2 ^ window.proposal.entries.length) :
    count (appendSuffix rows window.proposal.level (emitted window index)) < count rows := by
  let _ : Module.Finite (ZMod 2) GCMField := GF128Polynomial.modulus_monic.finite_adjoinRoot
  obtain ⟨candidate, detected⟩ := signature_detects_suffix window _ (emitted_bound window index)
    (emitted_signature window index positive inside)
  have decrease := informative_equations_lower_nullity (equations rows)
    (suffixEffect window.proposal.level (emitted window index)) (wordToField (vectors rows candidate))
    (vector_retained rows candidate) detected
  have before := count_eq_nullity rows
  have after := count_eq_nullity (appendSuffix rows window.proposal.level (emitted window index))
  rw [suffix_kernel] at after
  omega

theorem suffix_preserves_actual {rows : List Nat} (window : Window rows) (actual : GF128Bit.Word)
    (observe : Nat → Bool) (correct : Correct actual observe)
    (retained : wordToField actual ∈ LinearMap.ker (equations rows))
    (index : Nat) (positive : 0 < index) (inside : index < 2 ^ window.proposal.entries.length)
    (accepted : observe (emitted window index) = true) :
    wordToField actual ∈ LinearMap.ker (equations (appendSuffix rows window.proposal.level (emitted window index))) := by
  rw [suffix_kernel]
  apply correct_equations_preserve_actual _ _ _ retained
  have zero := (correct _ (emitted_nonzero window index positive inside)).mp accepted
  funext output
  exact congrFun zero (high window.proposal.level output)

theorem full_suffix_kernel_eq {rows : List Nat} (window : Window rows) (index : Nat)
    (inside : index < 2 ^ window.proposal.entries.length) :
    LinearMap.ker (equations (appendSuffix rows window.proposal.level (emitted window index))) =
      LinearMap.ker (equations (GCM64ControllerRows.append rows (emitted window index))) := by
  ext value
  obtain ⟨actual, rfl⟩ := wordToField_bijective.surjective value
  rw [suffix_kernel, appended_kernel, combined_kernel, combined_kernel]
  change (equations rows (wordToField actual) = 0 ∧
    suffixEffect window.proposal.level (emitted window index) (wordToField actual) = 0) ↔
      equations rows (wordToField actual) = 0 ∧ keyEffect (emitted window index) (wordToField actual) = 0
  constructor
  · rintro ⟨old, suffix⟩
    refine ⟨old, (full_zero_iff_tag window actual old index inside).mpr ?_⟩
    rw [tag_zero_iff window actual _ (emitted_bound window index)]
    intro output
    exact congrFun suffix output
  · rintro ⟨old, full⟩
    refine ⟨old, ?_⟩
    funext output
    exact congrFun full (high window.proposal.level output)

def improves {rows : List Nat} (window : Window rows) (index : Nat) : Bool :=
  decide ((CompleteBinaryController.result 128 (appendSuffix rows window.proposal.level (emitted window index)).get).rank >
    (CompleteBinaryController.result 128 rows.get).rank)

theorem improves_true {rows : List Nat} (window : Window rows) (index : Nat)
    (positive : 0 < index) (inside : index < 2 ^ window.proposal.entries.length) : improves window index = true := by
  have decrease := suffix_count_decreases window index positive inside
  have before := BinaryFreeColumns.computed_count 128 rows.get
  have after := BinaryFreeColumns.computed_count 128 (appendSuffix rows window.proposal.level (emitted window index)).get
  change _ + count rows = 128 at before
  change _ + count (appendSuffix rows window.proposal.level (emitted window index)) = 128 at after
  simp only [improves, decide_eq_true_eq]
  omega

def scan {rows : List Nat} (window : Window rows) (observe : Nat → Bool) : FiniteFirstAccepted.Result :=
  FiniteFirstAccepted.search (fun index => observe (emitted window index) && improves window index)
    1 (2 ^ window.proposal.entries.length - 1)

theorem scan_eq_public {rows : List Nat} (window : Window rows) (observe : Nat → Bool) :
    scan window observe = GCM64VariableWindow.search (basis window) observe := by
  apply GCM64FiniteController.bounded_search_congr
  intro index lower upper
  have inside : index < 2 ^ window.proposal.entries.length := by omega
  rw [improves_true window index (by omega) inside, Bool.and_true]
  rfl

theorem scan_correct {rows : List Nat} (window : Window rows) (actual : GF128Bit.Word)
    (observe : Nat → Bool) (correct : Correct actual observe)
    (retained : wordToField actual ∈ LinearMap.ker (equations rows)) :
    ∃ index, (scan window observe).answer = some index ∧
      (scan window observe).queries = index ∧ index ≤ 131071 ∧
      wordToField actual ∈ LinearMap.ker (equations (appendSuffix rows window.proposal.level (emitted window index))) ∧
      count (appendSuffix rows window.proposal.level (emitted window index)) < count rows := by
  have meaning : ∀ index, 0 < index → index < 2 ^ window.proposal.entries.length →
      (observe (emitted window index) = true ↔ tag window actual (BitVec.ofNat 2176 (emitted window index)) = 0) := by
    intro index positive inside
    rw [correct _ (emitted_nonzero window index positive inside)]
    exact full_zero_iff_tag window actual retained index inside
  obtain ⟨index, result, positive, inside, calls, cap, accepted, _⟩ :=
    GCM64VariableWindow.first_accepted (window_width window).2 (window_width window).1 (basis window)
      (tag window actual) (packedRows_xor _) (signature rows window.proposal.level)
      (packedRows_xor _) (packedRows_zero _) (validated_independent window) observe meaning
  rw [scan_eq_public]
  exact ⟨index, result, calls, cap, suffix_preserves_actual window actual observe correct retained index positive inside accepted,
    suffix_count_decreases window index positive inside⟩

noncomputable def orthogonal (value : GCMField) : Submodule (ZMod 2) (Fin 128 → ZMod 2) where
  carrier := {row | dot row (coordinates value) = 0}
  zero_mem' := by simp [dot]
  add_mem' := by
    intro left right leftZero rightZero
    change dot left (coordinates value) = 0 at leftZero
    change dot right (coordinates value) = 0 at rightZero
    change dot (left + right) (coordinates value) = 0
    rw [dot_add_rows, leftZero, rightZero, add_zero]
  smul_mem' := by
    intro scalar row zero
    have cases : scalar = 0 ∨ scalar = 1 := by
      fin_cases scalar
      · exact Or.inl rfl
      · exact Or.inr rfl
    rcases cases with rfl | rfl
    · simp [dot]
    · simpa only [one_smul] using zero

theorem equations_space (rows : List Nat) (value : GCMField) :
    equations rows value = 0 ↔ HighestPivotScan.inputSpace 128 rows ≤ orthogonal value := by
  rw [equations_zero_iff, HighestPivotScan.inputSpace, Submodule.span_le]
  constructor
  · intro zero vector member
    obtain ⟨row, old, rfl⟩ := List.mem_map.mp (List.mem_toFinset.mp member)
    exact zero row old
  · intro zero row member
    change unpackBits 128 row ∈ orthogonal value
    apply zero
    exact List.mem_toFinset.mpr (List.mem_map.mpr ⟨row, member, rfl⟩)

def canonical (rows : List Nat) : List Nat := HighestPivotScan.independentRows 128 rows

theorem canonical_kernel (rows : List Nat) :
    LinearMap.ker (equations (canonical rows)) = LinearMap.ker (equations rows) := by
  ext value
  change equations (canonical rows) value = 0 ↔ equations rows value = 0
  rw [equations_space, equations_space, canonical, HighestPivotOutput.output_span]

theorem canonical_count (rows : List Nat) : count (canonical rows) = count rows := by
  rw [count_eq_nullity, canonical_kernel]
  exact (count_eq_nullity rows).symm

theorem canonical_rank (rows : List Nat) :
    (CompleteBinaryController.result 128 (canonical rows).get).rank = (canonical rows).length :=
  (computed_independent_iff 128 (canonical rows).get).mp (HighestPivotOutput.output_independent 128 rows)

theorem preference_bounds (rows : List Nat) (active : 2 ≤ count rows) :
    16 ≤ min 31 (2176 / count rows - 1) ∧ min 31 (2176 / count rows - 1) ≤ 31 := by
  have countBound := count_le rows
  have positive : 0 < count rows := by omega
  have quotient : 17 ≤ 2176 / count rows := (Nat.le_div_iff_mul_le positive).mpr (by omega)
  exact ⟨le_min (by decide) (by omega), min_le_left _ _⟩

def preference (rows : List Nat) (active : 2 ≤ count rows) : Level :=
  ⟨min 31 (2176 / count rows - 1) - 16, by have := preference_bounds rows active; omega⟩

theorem preference_matches_source (rows : List Nat) (active : 2 ≤ count rows) :
    forced (preference rows active) = min 31 (2176 / count rows - 1) := by
  change 16 + (min 31 (2176 / count rows - 1) - 16) = _
  have := preference_bounds rows active
  omega

theorem scan_query_cap {rows : List Nat} (window : Window rows) (observe : Nat → Bool) :
    (scan window observe).queries ≤ 131071 := by
  have bound := FiniteFirstAccepted.queries_le
    (fun index => observe (emitted window index) && improves window index) 1 (2 ^ window.proposal.entries.length - 1)
  have power : 2 ^ window.proposal.entries.length ≤ 131072 :=
    Nat.pow_le_pow_right (by decide) (window_width window).2
  change (scan window observe).queries ≤ _ at bound
  omega

def run (observe : Nat → Bool) : Nat → List Nat → Report
  | 0, rows => terminal rows observe
  | fuel + 1, rows =>
    if active : 2 ≤ count rows then
      let window := select rows active (preference rows active)
      let searched := scan window observe
      match searched.answer with
      | none => ⟨none, searched.queries, 1⟩
      | some index =>
        let next := canonical (appendSuffix rows window.proposal.level (emitted window index))
        let tail := run observe fuel next
        ⟨tail.answer, searched.queries + tail.queries, tail.rounds + 1⟩
    else terminal rows observe

theorem run_bounds (observe : Nat → Bool) (fuel : Nat) (rows : List Nat) :
    (run observe fuel rows).queries ≤ fuel * 131071 + 1 ∧ (run observe fuel rows).rounds ≤ fuel := by
  induction fuel generalizing rows with
  | zero => exact ⟨terminal_query_cap rows observe, by simp [run, GCM64FiniteController.terminal_rounds]⟩
  | succ fuel ih =>
    rw [run]
    split
    · rename_i active
      set window := select rows active (preference rows active)
      have cap := scan_query_cap window observe
      cases answer : (scan window observe).answer with
      | none => simp only [answer]; constructor <;> omega
      | some index =>
        simp only [answer]
        have tail := ih (canonical (appendSuffix rows window.proposal.level (emitted window index)))
        constructor <;> omega
    · have cap := terminal_query_cap rows observe
      have rounds := GCM64FiniteController.terminal_rounds rows observe
      constructor <;> omega

theorem run_correct (observe : Nat → Bool) (actual : GF128Bit.Word) (correct : Correct actual observe)
    (fuel : Nat) (rows : List Nat)
    (retained : wordToField actual ∈ LinearMap.ker (equations rows)) (enough : count rows ≤ fuel + 1) :
    (run observe fuel rows).answer = some actual := by
  induction fuel generalizing rows with
  | zero => exact terminal_correct rows observe actual correct retained enough
  | succ fuel ih =>
    by_cases active : 2 ≤ count rows
    · rw [run, dite_eq_left active]
      set window := select rows active (preference rows active)
      obtain ⟨index, result, _, _, preserved, decrease⟩ := scan_correct window actual observe correct retained
      have nextRetained : wordToField actual ∈ LinearMap.ker
          (equations (canonical (appendSuffix rows window.proposal.level (emitted window index)))) := by
        rwa [canonical_kernel]
      have nextBound : count (canonical (appendSuffix rows window.proposal.level (emitted window index))) ≤ fuel + 1 := by
        rw [canonical_count]
        omega
      have next := ih _ nextRetained nextBound
      simpa only [result] using next
    · simpa only [run, active, dite_false] using
        terminal_correct rows observe actual correct retained (show count rows ≤ 1 by omega)

def recover (observe : Nat → Bool) : Report := run observe 127 (canonical [])

theorem recover_correct (actual : GF128Bit.Word) (observe : Nat → Bool) (correct : Correct actual observe) :
    (recover observe).answer = some actual := by
  apply run_correct observe actual correct 127 (canonical [])
  · rw [canonical_kernel]
    change equations [] (wordToField actual) = 0
    rw [equations_zero_iff]
    simp
  · exact count_le _

theorem recover_query_cap (observe : Nat → Bool) : (recover observe).queries ≤ 16646018 :=
  (run_bounds observe 127 (canonical [])).1

theorem recover_round_cap (observe : Nat → Bool) : (recover observe).rounds ≤ 127 :=
  (run_bounds observe 127 (canonical [])).2

theorem whole_bad_event_empty (observations : GF128Bit.Word → Nat → Bool)
    (correct : ∀ actual, Correct actual (observations actual)) :
    {actual | (recover (observations actual)).answer ≠ some actual} = ∅ := by
  ext actual
  simp only [Set.mem_ofPred_eq, Set.mem_empty_iff_false, iff_false, not_not]
  exact recover_correct actual (observations actual) (correct actual)

end Cryptopals.GCM64OptimizedController
