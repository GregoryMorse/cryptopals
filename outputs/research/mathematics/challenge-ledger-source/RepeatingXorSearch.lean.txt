import RepeatingXorSizes
import RepeatingXorPeriod
import Set1Entry

set_option autoImplicit false

/-! The complete finite repeating-XOR candidate program. Public settings
and ciphertext are its only inputs. Statistical size retention and English
separation are explicit correctness domains, not hidden execution oracles. -/
namespace Cryptopals.RepeatingXorSearch

open FixedXor SingleByteXor RepeatingXor RepeatingXorSizes

def columnData (data : List Byte) (size index : Nat) : List Byte :=
  ((data.zipIdx).filter (fun entry => entry.2 % size == index)).map Prod.fst

def columnLoop (size index : Nat) : Nat → List Byte → List Byte
  | _, [] => []
  | offset, byte :: rest =>
      if offset % size = index then byte :: columnLoop size index (offset + 1) rest
      else columnLoop size index (offset + 1) rest

theorem column_loop_indexed (data : List Byte) (size index offset : Nat) :
    columnLoop size index offset data =
      ((data.zipIdx offset).filter (fun entry => entry.2 % size == index)).map Prod.fst := by
  induction data generalizing offset with
  | nil => rfl
  | cons byte rest ih =>
      by_cases same : offset % size = index <;>
        simp only [columnLoop, same, ↓reduceIte, List.zipIdx_cons, List.filter_cons,
          List.map_cons, beq_iff_eq, ih]

theorem column_loop_xor (data key : List Byte) (index offset : Nat) :
    columnLoop key.length index offset (xorStream (keyStream key) offset data) =
      singleByteXor (columnLoop key.length index offset data) (key.getD index 0) := by
  induction data generalizing offset with
  | nil => rfl
  | cons byte rest ih =>
      by_cases same : offset % key.length = index
      · simp only [xorStream, columnLoop, same, ↓reduceIte, keyStream, singleByteXor,
          List.map_cons, ih]
      · simp only [xorStream, columnLoop, same, ↓reduceIte, ih]

theorem finite_column_xor (data key : List Byte) (index : Nat) :
    columnData (xorStream (keyStream key) 0 data) key.length index =
      singleByteXor (columnData data key.length index) (key.getD index 0) := by
  unfold columnData
  rw [← column_loop_indexed, ← column_loop_indexed]
  exact column_loop_xor data key index 0

def inferredKey (data : List Byte) (size : Nat) : List Byte :=
  List.ofFn (fun index : Fin size => SingleByteXor.recover (columnData data size index.val))

theorem inferred_key_length (data : List Byte) (size : Nat) : (inferredKey data size).length = size := by
  simp only [inferredKey, List.length_ofFn]

theorem inferred_column_score_maximal (data : List Byte) (size : Nat) (index : Fin size) (other : Byte) :
    SingleByteXor.score (columnData data size index.val) other ≤
      SingleByteXor.score (columnData data size index.val)
        ((inferredKey data size)[index.val]'(by rw [inferred_key_length]; exact index.isLt)) := by
  simpa only [inferredKey, List.getElem_ofFn] using recover_optimal (columnData data size index.val) other

theorem inferred_key_from_column_separation (data key : List Byte)
    (separated : ∀ index : Fin key.length, ∀ other : Byte, other ≠ key[index.val] →
      SingleByteXor.score (columnData data key.length index.val) other <
        SingleByteXor.score (columnData data key.length index.val) key[index.val]) :
    inferredKey data key.length = key := by
  have exactColumn (index : Fin key.length) :
      SingleByteXor.recover (columnData data key.length index.val) = key[index.val] :=
    recover_if_unique _ _ (separated index)
  unfold inferredKey
  simp only [exactColumn, List.ofFn_getElem]

structure Candidate where
  testedSize : Nat
  key : List Byte
  plaintext : List Byte
  deriving DecidableEq

def makeCandidate (data : List Byte) (entry : SizeScore) : Candidate :=
  let raw := inferredKey data entry.size
  let key := RepeatingXorPeriod.normalize raw
  ⟨entry.size, key, xorStream (keyStream key) 0 data⟩

def candidateScore (candidate : Candidate) : Rat :=
  mkRat (englishScore candidate.plaintext) candidate.plaintext.length

def candidates (settings : Settings) (data : List Byte) : List Candidate :=
  (retained settings data).map (makeCandidate data)

def recover (settings : Settings) (data : List Byte) : Option Candidate :=
  match candidates settings data with
  | [] => none
  | first :: rest => some (Search.bestBy candidateScore first rest)

theorem candidate_plaintext_length (data : List Byte) (entry : SizeScore) :
    (makeCandidate data entry).plaintext.length = data.length :=
  xorStream_length _ _ _

theorem candidate_uses_normalized_key (data : List Byte) (entry : SizeScore) :
    (makeCandidate data entry).plaintext = xorStream (keyStream (inferredKey data entry.size)) 0 data :=
  RepeatingXorPeriod.normalized_xor _ _ _

theorem candidate_key_bounds (settings : Settings) (data : List Byte) (entry : SizeScore)
    (member : entry ∈ retained settings data) :
    (makeCandidate data entry).key ≠ [] ∧ (makeCandidate data entry).key.length ≤ settings.maximumSize := by
  have domain := retained_domain settings data entry member
  have rawLength := inferred_key_length data entry.size
  have rawNonempty : inferredKey data entry.size ≠ [] := by
    intro empty
    rw [empty, List.length_nil] at rawLength
    have positive := domain.1
    omega
  refine ⟨RepeatingXorPeriod.normalized_nonempty _ rawNonempty, ?_⟩
  exact Nat.le_trans (RepeatingXorPeriod.normalized_length_le _) (by simpa only [rawLength] using domain.2.1)

theorem candidates_count (settings : Settings) (data : List Byte) :
    (candidates settings data).length ≤ settings.retainedSizes := by
  simpa only [candidates, List.length_map] using retained_count settings data

theorem source_candidates_nonempty (settings : Settings) (data : List Byte)
    (positive : 0 < settings.retainedSizes) (available : statistics settings data ≠ []) :
    candidates settings data ≠ [] := by
  have rankedLength := (rank_permutation (statistics settings data)).length_eq
  have sourcePositive : 0 < (statistics settings data).length :=
    Nat.pos_of_ne_zero (fun zero => available (List.length_eq_zero_iff.mp zero))
  intro empty
  have length : (candidates settings data).length =
      min settings.retainedSizes (rank (statistics settings data)).length := by
    simp only [candidates, retained, List.length_map, List.length_take]
  rw [empty, List.length_nil] at length
  omega

theorem recover_whole (settings : Settings) (data : List Byte)
    (positive : 0 < settings.retainedSizes) (available : statistics settings data ≠ []) :
    ∃ output, recover settings data = some output ∧
      (∃ entry ∈ retained settings data, output = makeCandidate data entry) ∧
      (∀ entry ∈ retained settings data, candidateScore (makeCandidate data entry) ≤ candidateScore output) := by
  have nonempty := source_candidates_nonempty settings data positive available
  cases formed : candidates settings data with
  | nil => exact False.elim (nonempty formed)
  | cons first rest =>
      have selected := Search.best_is_candidate candidateScore rest first
      have origin : Search.bestBy candidateScore first rest ∈ candidates settings data := by
        rw [formed]
        exact List.mem_cons.mpr selected
      obtain ⟨entry, member, equal⟩ := List.mem_map.mp origin
      refine ⟨Search.bestBy candidateScore first rest, ?_, ⟨entry, member, equal.symm⟩, ?_⟩
      · simp only [recover, formed]
      · intro entry present
        have candidateMember : makeCandidate data entry ∈ candidates settings data := List.mem_map.mpr ⟨entry, present, rfl⟩
        rw [formed] at candidateMember
        rcases List.mem_cons.mp candidateMember with same | later
        · subst first
          exact Search.best_ge_initial candidateScore rest _
        · exact Search.best_ge_member candidateScore rest first _ later

theorem recover_rejection_iff (settings : Settings) (data : List Byte) :
    recover settings data = none ↔ settings.retainedSizes = 0 ∨ statistics settings data = [] := by
  constructor
  · intro rejected
    by_cases zero : settings.retainedSizes = 0
    · exact Or.inl zero
    · by_cases empty : statistics settings data = []
      · exact Or.inr empty
      · obtain ⟨output, returned, _⟩ := recover_whole settings data (Nat.pos_of_ne_zero zero) empty
        rw [returned] at rejected
        cases rejected
  · rintro (zero | empty)
    · simp only [recover, candidates, retained, zero, List.take_zero, List.map_nil]
    · simp only [recover, candidates, retained, empty, rank, List.take_nil, List.map_nil]

theorem returned_decryption_exact (settings : Settings) (data : List Byte) (output : Candidate)
    (returned : recover settings data = some output) :
    output.plaintext = xorStream (keyStream output.key) 0 data ∧
      output.plaintext.length = data.length ∧ output.key ≠ [] ∧ output.key.length ≤ settings.maximumSize := by
  have inputDomain : 0 < settings.retainedSizes ∧ statistics settings data ≠ [] := by
    have notRejected : recover settings data ≠ none := by
      intro rejected
      rw [returned] at rejected
      cases rejected
    have guards := mt (recover_rejection_iff settings data).2 notRejected
    exact ⟨Nat.pos_of_ne_zero (fun zero => guards (Or.inl zero)), fun empty => guards (Or.inr empty)⟩
  obtain ⟨selected, sameReturn, ⟨entry, member, same⟩, _⟩ := recover_whole settings data inputDomain.1 inputDomain.2
  have sameOutput : output = makeCandidate data entry := (Option.some.inj (returned.symm.trans sameReturn)).trans same
  rw [sameOutput]
  exact ⟨rfl, candidate_plaintext_length data entry, candidate_key_bounds settings data entry member⟩

theorem recovered_true_plaintext (settings : Settings) (plaintext key : List Byte)
    (positive : 0 < settings.retainedSizes)
    (data : List Byte) (encrypted : data = xorStream (keyStream key) 0 plaintext)
    (sizeRetained : ∃ entry ∈ retained settings data, entry.size = key.length)
    (columns : ∀ index : Fin key.length, ∀ other : Byte, other ≠ key[index.val] →
      SingleByteXor.score (columnData data key.length index.val) other <
        SingleByteXor.score (columnData data key.length index.val) key[index.val])
    (separation : ∀ entry ∈ retained settings data,
      (makeCandidate data entry).key ≠ RepeatingXorPeriod.normalize key →
        candidateScore (makeCandidate data entry) <
          mkRat (englishScore plaintext) plaintext.length) :
    ∃ output, recover settings data = some output ∧ output.key = RepeatingXorPeriod.normalize key ∧ output.plaintext = plaintext := by
  obtain ⟨entry, member, size⟩ := sizeRetained
  have exactKey : inferredKey data entry.size = key := by
    rw [size]
    exact inferred_key_from_column_separation data key columns
  have decrypts : xorStream (keyStream (RepeatingXorPeriod.normalize key)) 0 data = plaintext := by
    rw [RepeatingXorPeriod.normalized_xor, encrypted, xorStream_twice]
  have trueCandidate : (makeCandidate data entry).key = RepeatingXorPeriod.normalize key ∧
      (makeCandidate data entry).plaintext = plaintext := by
    constructor
    · change RepeatingXorPeriod.normalize (inferredKey data entry.size) = RepeatingXorPeriod.normalize key
      rw [exactKey]
    · change xorStream (keyStream (RepeatingXorPeriod.normalize (inferredKey data entry.size))) 0 data = plaintext
      rw [exactKey]
      exact decrypts
  have available : statistics settings data ≠ [] := by
    intro empty
    have existsStat := retained_is_statistic settings data entry member
    rw [empty] at existsStat
    exact List.not_mem_nil existsStat
  obtain ⟨output, returned, ⟨other, otherMember, origin⟩, maximal⟩ := recover_whole settings data positive available
  have trueBound := maximal entry member
  have keyExact : output.key = RepeatingXorPeriod.normalize key := by
    by_cases same : output.key = RepeatingXorPeriod.normalize key
    · exact same
    · have different : (makeCandidate data other).key ≠ RepeatingXorPeriod.normalize key := by simpa only [origin] using same
      have lower := separation other otherMember different
      rw [← origin] at lower
      have targetScore : candidateScore (makeCandidate data entry) = mkRat (englishScore plaintext) plaintext.length := by
        simp only [candidateScore, trueCandidate.2]
      rw [targetScore] at trueBound
      exact False.elim ((Rat.not_lt.mpr trueBound) lower)
  refine ⟨output, returned, keyExact, ?_⟩
  rw [(returned_decryption_exact settings data output returned).1, keyExact]
  exact decrypts

end Cryptopals.RepeatingXorSearch
