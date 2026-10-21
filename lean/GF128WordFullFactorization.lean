import GF128WordFactorization

/-! Composition of square-free multiplicity layers with DDF and EDF. -/
namespace Cryptopals.GF128WordFullFactorization

open Polynomial
open GF128WordPolynomial
open GF128WordDivision
open GF128WordGCD
open GF128WordSquareFree
open GF128WordFrobenius
open GF128WordEDF
open GF128WordFactorization

abbrev Word := GF128Bit.Word
abbrev Field := GF128Rabin.GCMField

noncomputable def factorProduct : List (EDFBucket × Nat) → Polynomial Field
  | [] => 1
  | (factor, multiplicity) :: rest =>
      denote factor.value ^ multiplicity * factorProduct rest

theorem factorProduct_append (front back : List (EDFBucket × Nat)) :
    factorProduct (front ++ back) = factorProduct front * factorProduct back := by
  induction front with
  | nil => simp [factorProduct]
  | cons entry rest inductionHypothesis =>
      rcases entry with ⟨factor, multiplicity⟩
      simp only [List.cons_append, factorProduct, inductionHypothesis]
      ring

theorem factorProduct_map (leaves : List EDFBucket) (multiplicity : Nat) :
    factorProduct (leaves.map fun leaf => (leaf, multiplicity)) =
      bucketProduct leaves ^ multiplicity := by
  induction leaves with
  | nil => simp [factorProduct, bucketProduct]
  | cons leaf rest inductionHypothesis =>
      simp only [List.map_cons, factorProduct, bucketProduct,
        mul_pow, inductionHypothesis]

/-- All square-free Yun layers compose into an irreducible factorization,
    with each layer's positive multiplicity attached to every EDF leaf. -/
theorem certifiedLayers_factorization (layers : List (List Word × Nat))
    (valid : ValidLayers layers)
    (squarefree : ∀ entry ∈ layers, Squarefree (denote entry.1)) :
    ∃ factors : List (EDFBucket × Nat),
      factorProduct factors = yunProduct layers ∧
      ∀ entry ∈ factors,
        Irreducible (denote entry.1.value) ∧ 0 < entry.2 := by
  induction layers with
  | nil =>
      exact ⟨[], by simp [factorProduct, yunProduct], by simp⟩
  | cons layer rest inductionHypothesis =>
      obtain ⟨monic, _, multiplicityPositive⟩ := valid layer (by simp)
      have layerSquarefree := squarefree layer (by simp)
      let state := ddfInitial layer.1
        (trimWords_nonempty_of_denote_nonzero layer.1 monic.ne_zero)
        monic layerSquarefree
      obtain ⟨leaves, leavesProduct, leavesIrreducible⟩ :=
        squarefree_factorization state
      have restValid : ValidLayers rest := by
        intro entry member
        exact valid entry (by simp [member])
      have restSquarefree : ∀ entry ∈ rest,
          Squarefree (denote entry.1) := by
        intro entry member
        exact squarefree entry (by simp [member])
      obtain ⟨tail, tailProduct, tailValid⟩ :=
        inductionHypothesis restValid restSquarefree
      let head := leaves.map fun leaf => (leaf, layer.2)
      refine ⟨head ++ tail, ?_, ?_⟩
      · rw [factorProduct_append]
        change factorProduct (leaves.map fun leaf => (leaf, layer.2)) *
          factorProduct tail = yunProduct (layer :: rest)
        rw [factorProduct_map, leavesProduct, tailProduct]
        rfl
      · intro entry member
        rcases List.mem_append.mp member with inHead | inTail
        · obtain ⟨leaf, leafMember, same⟩ := List.mem_map.mp inHead
          subst entry
          exact ⟨leavesIrreducible leaf leafMember, multiplicityPositive⟩
        · exact tailValid entry inTail

/-- Computably run exhaustive DDF and EDF on every checked square-free
    multiplicity layer. The evidence arguments erase at runtime. -/
def certifiedLayersRun :
    (layers : List (List Word × Nat)) →
    ValidLayers layers →
    (∀ entry ∈ layers, Squarefree (denote entry.1)) →
    List (EDFBucket × Nat)
  | [], _, _ => []
  | layer :: rest, valid, squarefree =>
      let monic := (valid layer (by simp)).1
      let state := ddfInitial layer.1
        (trimWords_nonempty_of_denote_nonzero layer.1 monic.ne_zero)
        monic (squarefree layer (by simp))
      let leaves := ddfEdfRun ((trimWords state.current).length - 1) state
      leaves.map (fun leaf => (leaf, layer.2)) ++
        certifiedLayersRun rest
          (by
            intro entry member
            exact valid entry (by simp [member]))
          (by
            intro entry member
            exact squarefree entry (by simp [member]))

theorem certifiedLayersRun_correct (layers : List (List Word × Nat))
    (valid : ValidLayers layers)
    (squarefree : ∀ entry ∈ layers, Squarefree (denote entry.1)) :
    factorProduct (certifiedLayersRun layers valid squarefree) =
        yunProduct layers ∧
      ∀ entry ∈ certifiedLayersRun layers valid squarefree,
        Irreducible (denote entry.1.value) ∧ 0 < entry.2 := by
  induction layers with
  | nil =>
      exact ⟨by simp [certifiedLayersRun, factorProduct, yunProduct],
        by simp [certifiedLayersRun]⟩
  | cons layer rest inductionHypothesis =>
      obtain ⟨monic, _, multiplicityPositive⟩ := valid layer (by simp)
      let state := ddfInitial layer.1
        (trimWords_nonempty_of_denote_nonzero layer.1 monic.ne_zero)
        monic (squarefree layer (by simp))
      have headCertificate := ddfEdfRun_total_certificate state
      have restValid : ValidLayers rest := by
        intro entry member
        exact valid entry (by simp [member])
      have restSquarefree : ∀ entry ∈ rest,
          Squarefree (denote entry.1) := by
        intro entry member
        exact squarefree entry (by simp [member])
      obtain ⟨tailProduct, tailValid⟩ :=
        inductionHypothesis restValid restSquarefree
      constructor
      · change factorProduct
          ((ddfEdfRun ((trimWords state.current).length - 1) state).map
            (fun leaf => (leaf, layer.2)) ++
            certifiedLayersRun rest restValid restSquarefree) =
              yunProduct (layer :: rest)
        rw [factorProduct_append, factorProduct_map,
          headCertificate.1, tailProduct]
        rfl
      · intro entry member
        change entry ∈
          (ddfEdfRun ((trimWords state.current).length - 1) state).map
            (fun leaf => (leaf, layer.2)) ++
            certifiedLayersRun rest restValid restSquarefree at member
        rcases List.mem_append.mp member with inHead | inTail
        · obtain ⟨leaf, leafMember, same⟩ := List.mem_map.mp inHead
          subst entry
          exact ⟨headCertificate.2 leaf leafMember, multiplicityPositive⟩
        · exact tailValid entry inTail

/-- The checked square-free decomposition is total for monic nonzero input.
    This constructor exposes its computed layers together with the proof that
    the Boolean validator accepted them. -/
def certifiedSquareFreeLayers (value : List Word)
    (nonempty : trimWords value ≠ [])
    (monic : (denote value).Monic) :
    { layers : List (List Word × Nat) //
      squareFreeCheckedCertified value nonempty monic = some layers } := by
  have accepted : squareFreeCheckedCertified value nonempty monic ≠ none := by
    intro none
    obtain ⟨layers, some⟩ :=
      squareFreeCheckedCertified_complete value nonempty monic
    rw [none] at some
    contradiction
  cases result : squareFreeCheckedCertified value nonempty monic with
  | none => exact False.elim (accepted result)
  | some layers => exact ⟨layers, rfl⟩

/-- Execute checked square-free decomposition, then exhaustive DDF and EDF,
    returning the irreducible leaves with their positive multiplicities. -/
def factorMonicWords (value : List Word)
    (nonempty : trimWords value ≠ [])
    (monic : (denote value).Monic) : List (EDFBucket × Nat) :=
  let certified := certifiedSquareFreeLayers value nonempty monic
  let quality := squareFreeCheckedCertified_sound value nonempty monic
    certified.1 certified.2
  certifiedLayersRun certified.1 quality.2.1 quality.2.2

theorem factorMonicWords_correct (value : List Word)
    (nonempty : trimWords value ≠ [])
    (monic : (denote value).Monic) :
    factorProduct (factorMonicWords value nonempty monic) = denote value ∧
      ∀ entry ∈ factorMonicWords value nonempty monic,
        Irreducible (denote entry.1.value) ∧ 0 < entry.2 := by
  let certified := certifiedSquareFreeLayers value nonempty monic
  let quality := squareFreeCheckedCertified_sound value nonempty monic
    certified.1 certified.2
  have leaves := certifiedLayersRun_correct certified.1
    quality.2.1 quality.2.2
  exact ⟨leaves.1.trans quality.1, leaves.2⟩

/-- The complete checked square-free/DDF/EDF pipeline admits a factor list
    whose irreducible powers reconstruct every nonzero monic input. -/
theorem full_factorization (value : List Word)
    (nonempty : trimWords value ≠ [])
    (monic : (denote value).Monic) :
    ∃ factors : List (EDFBucket × Nat),
      factorProduct factors = denote value ∧
      ∀ entry ∈ factors,
        Irreducible (denote entry.1.value) ∧ 0 < entry.2 := by
  exact ⟨factorMonicWords value nonempty monic,
    factorMonicWords_correct value nonempty monic⟩

/-- Monic normalization retains the original nonzero leading coefficient,
    so the factorization certificate also reconstructs nonmonic inputs. -/
theorem leading_scalar_reconstruction (value : List Word)
    (nonempty : trimWords value ≠ []) :
    C (GF128Rabin.wordToField ((trimWords value).getLast nonempty)) *
      denote (monicWords value) = denote value := by
  let top := (trimWords value).getLast nonempty
  have topNonzero : top ≠ 0 :=
    canonical_getLast_nonzero (trimWords value) (trimWords_idempotent value) nonempty
  have mappedNonzero : GF128Rabin.wordToField top ≠ 0 := by
    intro zero
    exact topNonzero ((GF128Rabin.wordToField_eq_zero_iff top).mp zero)
  rw [monicWords_refines value nonempty,
    GF128Power.inverseWord_refines_field top topNonzero]
  calc
    C (GF128Rabin.wordToField top) *
        (C (GF128Rabin.wordToField top)⁻¹ * denote value) =
        C (GF128Rabin.wordToField top * (GF128Rabin.wordToField top)⁻¹) *
          denote value := by rw [← mul_assoc, ← map_mul]
    _ = denote value := by rw [mul_inv_cancel₀ mappedNonzero, map_one, one_mul]

/-- Executable complete factorization for every nonzero coefficient list.
    The caller retains the original leading word as the scalar. -/
def factorWords (value : List Word)
    (nonempty : trimWords value ≠ []) : List (EDFBucket × Nat) :=
  let monic := monicWords_is_monic value nonempty
  factorMonicWords (monicWords value)
    (trimWords_nonempty_of_denote_nonzero (monicWords value) monic.ne_zero)
    monic

theorem factorWords_correct (value : List Word)
    (nonempty : trimWords value ≠ []) :
    C (GF128Rabin.wordToField ((trimWords value).getLast nonempty)) *
        factorProduct (factorWords value nonempty) = denote value ∧
      ∀ entry ∈ factorWords value nonempty,
        Irreducible (denote entry.1.value) ∧ 0 < entry.2 := by
  let monic := monicWords_is_monic value nonempty
  let normalizedNonempty :=
    trimWords_nonempty_of_denote_nonzero (monicWords value) monic.ne_zero
  have certified := factorMonicWords_correct (monicWords value)
    normalizedNonempty monic
  constructor
  · change C (GF128Rabin.wordToField ((trimWords value).getLast nonempty)) *
      factorProduct (factorMonicWords (monicWords value)
        normalizedNonempty monic) = denote value
    rw [certified.1]
    exact leading_scalar_reconstruction value nonempty
  · change ∀ entry ∈ factorMonicWords (monicWords value)
      normalizedNonempty monic,
        Irreducible (denote entry.1.value) ∧ 0 < entry.2
    exact certified.2

/-- Every nonzero word polynomial has the same leading scalar and the same
    complete irreducible multiplicity factorization as the host pipeline. -/
theorem full_factorization_with_leading (value : List Word)
    (nonempty : trimWords value ≠ []) :
    ∃ factors : List (EDFBucket × Nat),
      C (GF128Rabin.wordToField ((trimWords value).getLast nonempty)) *
        factorProduct factors = denote value ∧
      ∀ entry ∈ factors,
        Irreducible (denote entry.1.value) ∧ 0 < entry.2 := by
  exact ⟨factorWords value nonempty, factorWords_correct value nonempty⟩

end Cryptopals.GF128WordFullFactorization
