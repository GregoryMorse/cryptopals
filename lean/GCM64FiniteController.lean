import GCM64TerminalReadout

set_option autoImplicit false
set_option maxRecDepth 10000
set_option exponentiation.threshold 4096

/-! Complete counted controller for the fixed sixteen-forced-bit route.
The program receives public Boolean observations only. All successive
candidate bases are recomputed by manual packed elimination. -/
namespace Cryptopals.GCM64FiniteController

open GF128Rabin GCMLengthExtension GCM64CandidateBasis GCM64ControllerRows
open GCM64TerminalReadout GCM64RankRefinement GCM64ComputedScan
open GCM64PackedGrayWindow GCM64HostSignatureRows GCM64PackedSignatureEffect

def emitted (rows : List Nat) (active : 2 ≤ count rows) (index : Nat) : Nat :=
  tweak (vectors rows) active (computed_independent rows) index

def publicScan (rows : List Nat) (active : 2 ≤ count rows) (observe : Nat → Bool) :
    FiniteFirstAccepted.Result :=
  FiniteFirstAccepted.search (fun index => observe (emitted rows active index)) 1 131071

theorem bounded_search_congr (left right : Nat → Bool) (start fuel : Nat)
    (equal : ∀ index, start ≤ index → index < start + fuel → left index = right index) :
    FiniteFirstAccepted.search left start fuel = FiniteFirstAccepted.search right start fuel := by
  induction fuel generalizing start with
  | zero => rfl
  | succ fuel ih =>
    rw [FiniteFirstAccepted.search, FiniteFirstAccepted.search, equal start (by omega) (by omega)]
    split
    · rfl
    · rw [ih (start + 1) (fun index lower upper => equal index (by omega) (by omega))]

theorem effect_zero_iff_residual (actual : GF128Bit.Word) (value : Nat)
    (bounded : value < 2 ^ 2176)
    (forced : packedRows (GCM64PackedGrayWindow.forcedRows actual) (BitVec.ofNat 2176 value) = 0) :
    keyEffect value (wordToField actual) = 0 ↔ actualConstraint actual (BitVec.ofNat 2176 value) = 0 := by
  constructor
  · intro zero
    apply BitVec.eq_of_getLsbD_eq_iff.mpr
    intro position inside
    let output : Fin 16 := ⟨position, inside⟩
    have cell := congrFun zero (highOutput output)
    rw [key_effect_word] at cell
    have effect := manualPackedDot_eq_dotZ
      (GCM64PackedDependency.candidateEquation (highOutput output) actual.toNat)
      (BitVec.ofNat 2176 value)
    have encoded : (BitVec.ofNat 2176 value).toNat = value := by
      rw [BitVec.toNat_ofNat, Nat.mod_eq_of_lt bounded]
    rw [encoded, GCM64CandidateEffect.packed_tweak_manual_dot_effect] at effect
    have dotZero := effect.symm.trans cell
    change (packedRows (GCM64PackedGrayWindow.residualRows actual) _).getLsbD output.val =
      (0 : BitVec 16).getLsbD output.val
    rw [packedRows_bit]
    change decide (dotZ (GCM64PackedDependency.candidateEquation (highOutput output) actual.toNat)
      (BitVec.ofNat 2176 value) = 1) = (0 : BitVec 16).getLsbD output.val
    simp [dotZero]
  · intro remaining
    exact full_tag_zero_key_effect actual value bounded (full_tag_zero_of_halves actual _ forced remaining)

theorem emitted_nonzero (rows : List Nat) (active : 2 ≤ count rows)
    (index : Nat) (positive : 0 < index) (cap : index ≤ 131071) : emitted rows active index ≠ 0 := by
  have informative := every_positive_tweak_informative (vectors rows) active
    (computed_independent rows) index positive cap
  intro zero
  change sourceRowSignature (vectors rows) (emitted rows active index) ≠ 0 at informative
  rw [zero, source_signature_zero] at informative
  exact informative rfl

theorem observation_matches (rows : List Nat) (active : 2 ≤ count rows)
    (actual : GF128Bit.Word) (observe : Nat → Bool) (correct : Correct actual observe)
    (retained : wordToField actual ∈ LinearMap.ker (equations rows))
    (index : Nat) (positive : 0 < index) (cap : index ≤ 131071) :
    observe (emitted rows active index) =
      test (vectors rows) active (computed_independent rows) (actualConstraint actual) index := by
  apply Bool.eq_iff_iff.mpr
  rw [correct _ (emitted_nonzero rows active index positive cap)]
  have forced := actual_forced_zero_from_span (vectors rows) actual
    (actual_in_span rows actual retained) _
    (computed_tweak_bounded (vectors rows) active (computed_independent rows) index)
    (computed_tweak_forced_zero (vectors rows) active (computed_independent rows) index cap)
  change keyEffect (tweak (vectors rows) active (computed_independent rows) index)
    (wordToField actual) = 0 ↔ _
  rw [effect_zero_iff_residual actual _
    (computed_tweak_bounded (vectors rows) active (computed_independent rows) index) forced]
  simp only [test, decide_eq_true_eq]

theorem public_scan_eq (rows : List Nat) (active : 2 ≤ count rows)
    (actual : GF128Bit.Word) (observe : Nat → Bool) (correct : Correct actual observe)
    (retained : wordToField actual ∈ LinearMap.ker (equations rows)) :
    publicScan rows active observe =
      scan (vectors rows) active (computed_independent rows) (actualConstraint actual) := by
  apply bounded_search_congr
  intro index lower upper
  exact observation_matches rows active actual observe correct retained index (by omega) (by omega)

theorem public_scan_progress (rows : List Nat) (active : 2 ≤ count rows)
    (actual : GF128Bit.Word) (observe : Nat → Bool) (correct : Correct actual observe)
    (retained : wordToField actual ∈ LinearMap.ker (equations rows)) :
    ∃ index, (publicScan rows active observe).answer = some index ∧
      wordToField actual ∈ LinearMap.ker (equations (append rows (emitted rows active index))) ∧
      count (append rows (emitted rows active index)) < count rows := by
  rw [public_scan_eq rows active actual observe correct retained]
  exact recomputed_count_decreases rows active actual retained

def run (observe : Nat → Bool) : Nat → List Nat → Report
  | 0, rows => terminal rows observe
  | fuel + 1, rows =>
    if active : 2 ≤ count rows then
      let searched := publicScan rows active observe
      match searched.answer with
      | none => ⟨none, searched.queries, 1⟩
      | some index =>
        let tail := run observe fuel (append rows (emitted rows active index))
        ⟨tail.answer, searched.queries + tail.queries, tail.rounds + 1⟩
    else terminal rows observe

theorem terminal_rounds (rows : List Nat) (observe : Nat → Bool) :
    (terminal rows observe).rounds = 0 := by
  unfold terminal
  split <;> (try split) <;> rfl

theorem run_bounds (observe : Nat → Bool) (fuel : Nat) (rows : List Nat) :
    (run observe fuel rows).queries ≤ fuel * 131071 + 1 ∧ (run observe fuel rows).rounds ≤ fuel := by
  induction fuel generalizing rows with
  | zero => exact ⟨terminal_query_cap rows observe, by simp [run, terminal_rounds]⟩
  | succ fuel ih =>
    rw [run]
    split
    · rename_i active
      have cap : (publicScan rows active observe).queries ≤ 131071 :=
        FiniteFirstAccepted.queries_le _ _ _
      cases answer : (publicScan rows active observe).answer with
      | none => simp only [answer]; constructor <;> omega
      | some index =>
        simp only [answer]
        have tail := ih (append rows (emitted rows active index))
        constructor <;> omega
    · have cap := terminal_query_cap rows observe
      have rounds := terminal_rounds rows observe
      constructor <;> omega

theorem run_correct (observe : Nat → Bool) (actual : GF128Bit.Word) (correct : Correct actual observe)
    (fuel : Nat) (rows : List Nat)
    (retained : wordToField actual ∈ LinearMap.ker (equations rows)) (enough : count rows ≤ fuel + 1) :
    (run observe fuel rows).answer = some actual := by
  induction fuel generalizing rows with
  | zero => exact terminal_correct rows observe actual correct retained enough
  | succ fuel ih =>
    by_cases active : 2 ≤ count rows
    · obtain ⟨index, answer, nextRetained, decrease⟩ := public_scan_progress rows active actual observe correct retained
      have next := ih (append rows (emitted rows active index)) nextRetained (by omega)
      simpa only [run, active, dite_true, answer] using next
    · simpa only [run, active, dite_false] using
        terminal_correct rows observe actual correct retained (show count rows ≤ 1 by omega)

def recover (observe : Nat → Bool) : Report := run observe 127 []

theorem recover_correct (actual : GF128Bit.Word) (observe : Nat → Bool) (correct : Correct actual observe) :
    (recover observe).answer = some actual := by
  apply run_correct observe actual correct 127 []
  · change equations [] (wordToField actual) = 0
    rw [equations_zero_iff]
    simp
  · exact count_le []

theorem recover_query_cap (observe : Nat → Bool) : (recover observe).queries ≤ 16646018 := by
  exact (run_bounds observe 127 []).1

theorem recover_round_cap (observe : Nat → Bool) : (recover observe).rounds ≤ 127 :=
  (run_bounds observe 127 []).2

theorem whole_bad_event_empty (observations : GF128Bit.Word → Nat → Bool)
    (correct : ∀ actual, Correct actual (observations actual)) :
    {actual | (recover (observations actual)).answer ≠ some actual} = ∅ := by
  ext actual
  simp only [Set.mem_ofPred_eq, Set.mem_empty_iff_false, iff_false, not_not]
  exact recover_correct actual (observations actual) (correct actual)

end Cryptopals.GCM64FiniteController
