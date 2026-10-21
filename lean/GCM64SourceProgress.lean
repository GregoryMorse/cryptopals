import GCM64UniversalWordWindow
import GCM64ProjectedMapSurjective
import GCM64CandidateEffect
import Solution8_64

/-! Compose the source-word interpolation window with the linear-algebra
    progress argument used by the Challenge 64 fallback. -/
namespace Cryptopals.GCM64SourceProgress

open Cryptopals.GCM64UniversalWordWindow
open Cryptopals.GF128Rabin Cryptopals.GCMLengthExtension
open Cryptopals.GCM64SmallCandidateRank
open Cryptopals.GCM64CandidateEffect

set_option autoImplicit false
set_option maxHeartbeats 1000000

private local instance : CharP GCMField 2 :=
  charP_of_injective_algebraMap' (ZMod 2) 2

noncomputable def wordEffectLinear
    (edits : Fin 17 → GF128Bit.Word) (output : Fin 32) :
    GCMField →ₗ[ZMod 2] ZMod 2 :=
  (fieldBasis.coord
    ⟨output.val, by rw [GF128Polynomial.modulus_natDegree]; omega⟩).comp
      ((mooreLinear (fun i => wordToField (edits i))).comp fieldSquareLinear)

theorem wordEffectLinear_word
    (edits : Fin 17 → GF128Bit.Word) (output : Fin 32)
    (candidate : GF128Bit.Word) :
    wordEffectLinear edits output (wordToField candidate) =
      wordEffect edits candidate output := by
  change fieldBasis.coord
      ⟨output.val, by rw [GF128Polynomial.modulus_natDegree]; omega⟩
        ((moorePolynomial (fun i => wordToField (edits i))).eval
          (wordToField candidate ^ 2)) = _
  rw [← sourceWordMap_eq_moore_square]
  rfl

theorem wordEffect_zero_on_candidate_span {n : ℕ}
    (edits : Fin 17 → GF128Bit.Word)
    (candidates : Fin n → GF128Bit.Word)
    (actual : GF128Bit.Word) (output : Fin 32)
    (actualInSpan : wordToField actual ∈
      Submodule.span (ZMod 2) (Set.range (fun i => wordToField (candidates i))))
    (basisZero : ∀ candidate : Fin n,
      wordEffect edits (candidates candidate) output = 0) :
    wordEffect edits actual output = 0 := by
  have allBasis : ∀ candidate : Fin n,
      wordEffectLinear edits output (wordToField (candidates candidate)) = 0 := by
    intro candidate
    rw [wordEffectLinear_word]
    exact basisZero candidate
  have inclusion :
      Submodule.span (ZMod 2)
        (Set.range (fun i => wordToField (candidates i))) ≤
      LinearMap.ker (wordEffectLinear edits output) := by
    apply Submodule.span_le.mpr
    rintro value ⟨candidate, rfl⟩
    exact allBasis candidate
  have result := inclusion actualInSpan
  change wordEffectLinear edits output (wordToField actual) = 0 at result
  rw [wordEffectLinear_word] at result
  exact result

noncomputable def selectionMap {β : Type*} [Fintype β]
    (matrix : Fin 17 → β → ZMod 2) :
    (Fin 17 → ZMod 2) →ₗ[ZMod 2] (β → ZMod 2) where
  toFun coefficients output :=
    ∑ choice : Fin 17, coefficients choice * matrix choice output
  map_add' left right := by
    funext output
    simp only [Pi.add_apply, add_mul, Finset.sum_add_distrib]
  map_smul' scalar coefficients := by
    funext output
    simp only [Pi.smul_apply, smul_eq_mul, RingHom.id_apply, mul_assoc,
      Finset.mul_sum]

theorem identity_selectionMap :
    selectionMap (fun choice other : Fin 17 =>
      if choice = other then 1 else 0) = LinearMap.id := by
  ext coefficients other
  simp [selectionMap]

private theorem binary_scalar (scalar : ZMod 2) :
    scalar = 0 ∨ scalar = 1 := by
  fin_cases scalar
  · exact Or.inl rfl
  · exact Or.inr rfl

def selectedWordEdits (choices : Fin 17 → (Fin 17 → GF128Bit.Word))
    (coefficients : Fin 17 → ZMod 2) :
    List (Fin 17) → Fin 17 → GF128Bit.Word
  | [], _ => 0
  | choice :: rest, power =>
      (if coefficients choice = 1 then choices choice power else 0) ^^^
        selectedWordEdits choices coefficients rest power

theorem selectedWordEdits_effect
    (choices : Fin 17 → (Fin 17 → GF128Bit.Word))
    (coefficients : Fin 17 → ZMod 2)
    (indices : List (Fin 17)) (candidate : GF128Bit.Word)
    (output : Fin 32) :
    wordEffect (selectedWordEdits choices coefficients indices) candidate output =
      (indices.map fun choice =>
        coefficients choice *
          wordEffect (choices choice) candidate output).sum := by
  induction indices with
  | nil =>
      simpa [selectedWordEdits] using
        congrFun (wordEffect_zero candidate) output
  | cons choice rest ih =>
      by_cases chosen : coefficients choice = 1
      · simp [selectedWordEdits, chosen, wordEffect_xor_edits, ih]
      · have zero : coefficients choice = 0 := by
          rcases binary_scalar (coefficients choice) with zero | one
          · exact zero
          · exact False.elim (chosen one)
        simp [selectedWordEdits, zero, ih]

def packedSourceEdits (choices : Fin 17 → (Fin 17 → GF128Bit.Word))
    (coefficients : Fin 17 → ZMod 2) : Fin 17 → GF128Bit.Word :=
  selectedWordEdits choices coefficients (List.finRange 17)

theorem packedSourceEdits_effect
    (choices : Fin 17 → (Fin 17 → GF128Bit.Word))
    (coefficients : Fin 17 → ZMod 2)
    (candidate : GF128Bit.Word) (output : Fin 32) :
    wordEffect (packedSourceEdits choices coefficients) candidate output =
      ∑ choice : Fin 17, coefficients choice *
        wordEffect (choices choice) candidate output := by
  rw [packedSourceEdits, selectedWordEdits_effect]
  rw [← List.sum_toFinset _ (List.nodup_finRange 17),
    List.toFinset_finRange]

/-- If the actual key lies in the candidate span, the source window has a
    nonzero combination invisible in all 32 tag bits yet with a nonzero
    public effect on a surviving candidate/row. -/
theorem universal_source_window_progress {n : ℕ}
    (atLeastTwo : 2 ≤ n)
    (candidates : Fin n → GF128Bit.Word)
    (independent : LinearIndependent (ZMod 2)
      (fun i => Cryptopals.GF128Rabin.wordToField (candidates i)))
    (actual : GF128Bit.Word)
    (actualInSpan : wordToField actual ∈
      Submodule.span (ZMod 2) (Set.range (fun i => wordToField (candidates i)))) :
    ∃ choices : Fin 17 → (Fin 17 → GF128Bit.Word),
      ∃ slots : Fin 17 → Fin n × Fin 32,
        ∃ coefficients : Fin 17 → ZMod 2,
          (∀ choice : Fin 17, ∀ candidate : Fin n,
            ∀ row : Fin 32, row.val < 16 →
              wordEffect (choices choice) (candidates candidate) row = 0) ∧
          coefficients ≠ 0 ∧
          (∀ row : Fin 32,
            ∑ choice : Fin 17, coefficients choice *
              wordEffect (choices choice) actual row = 0) ∧
          (∃ other : Fin 17,
            (∑ choice : Fin 17, coefficients choice *
              wordEffect (choices choice)
                (candidates (slots other).1) (slots other).2) ≠ 0) := by
  obtain ⟨choices, slots, forced, independentSlots⟩ :=
    universal_seventeen_effect_window atLeastTwo candidates independent
  let tag : (Fin 17 → ZMod 2) →ₗ[ZMod 2] (Fin 16 → ZMod 2) :=
    selectionMap (fun choice row =>
      wordEffect (choices choice) actual ⟨row.val + 16, by omega⟩)
  obtain ⟨coefficients, nonzero, accepted⟩ :=
    Cryptopals.TruncatedGCM.extra_direction_forces_nonzero_kernel 16 tag
  refine ⟨choices, slots, coefficients, forced, nonzero, ?_, ?_⟩
  · intro row
    by_cases low : row.val < 16
    · have eachZero (choice : Fin 17) :
          wordEffect (choices choice) actual row = 0 :=
        wordEffect_zero_on_candidate_span (choices choice) candidates
          actual row actualInSpan (fun candidate => forced choice candidate row low)
      simp [eachZero]
    · let suffix : Fin 16 := ⟨row.val - 16, by omega⟩
      have rowEq : (⟨suffix.val + 16, by omega⟩ : Fin 32) = row :=
        Fin.ext (by dsimp [suffix]; omega)
      have suffixZero := congrFun accepted suffix
      change (∑ choice : Fin 17, coefficients choice *
        wordEffect (choices choice) actual
          ⟨suffix.val + 16, by omega⟩) = 0 at suffixZero
      simpa only [rowEq] using suffixZero
  · have nonzeroCoordinate : ∃ other : Fin 17, coefficients other ≠ 0 := by
      by_contra none
      apply nonzero
      funext other
      by_contra different
      exact none ⟨other, different⟩
    obtain ⟨other, different⟩ := nonzeroCoordinate
    refine ⟨other, ?_⟩
    have reduced :
        (∑ choice : Fin 17, coefficients choice *
          wordEffect (choices choice)
            (candidates (slots other).1) (slots other).2) =
          coefficients other := by
      simp_rw [independentSlots]
      simp
    exact reduced.symm ▸ different

/-- The successful linear combination is an actual seventeen-word edit
    vector, assembled by XOR from the selected source-word choices. -/
theorem universal_source_edit_progress {n : ℕ}
    (atLeastTwo : 2 ≤ n)
    (candidates : Fin n → GF128Bit.Word)
    (independent : LinearIndependent (ZMod 2)
      (fun i => wordToField (candidates i)))
    (actual : GF128Bit.Word)
    (actualInSpan : wordToField actual ∈
      Submodule.span (ZMod 2) (Set.range (fun i => wordToField (candidates i)))) :
    ∃ edits : Fin 17 → GF128Bit.Word,
      edits ≠ (fun _ => 0) ∧
      (∀ row : Fin 32, wordEffect edits actual row = 0) ∧
      (∃ candidate : Fin n, ∃ row : Fin 32,
        wordEffect edits (candidates candidate) row ≠ 0) := by
  obtain ⟨choices, slots, coefficients, _forced, _nonzero,
    invisible, other, visible⟩ :=
      universal_source_window_progress atLeastTwo candidates
        independent actual actualInSpan
  let edits := packedSourceEdits choices coefficients
  have visibleEdit :
      wordEffect edits (candidates (slots other).1) (slots other).2 ≠ 0 := by
    rw [packedSourceEdits_effect]
    exact visible
  refine ⟨edits, ?_, ?_, ⟨(slots other).1, (slots other).2, visibleEdit⟩⟩
  · intro zero
    rw [zero] at visibleEdit
    have zeroEffect := congrFun
      (wordEffect_zero (candidates (slots other).1)) (slots other).2
    exact visibleEdit zeroEffect
  · intro row
    rw [packedSourceEdits_effect]
    exact invisible row

end Cryptopals.GCM64SourceProgress
