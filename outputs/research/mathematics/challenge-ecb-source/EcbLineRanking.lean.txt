import Solution1_8

set_option autoImplicit false

/-! The actual manual nested-pair counter, streaming insertion order and
strict parsed-line composition. No expected ciphertext/index is an input.
The theorem concerns repetition and ranking, not universal mode inference. -/
namespace Cryptopals.EcbLineRanking

open FixedXor DetectECB

def equalAfter {A : Type} [BEq A] (value : A) : List A → Nat
  | [] => 0
  | first :: rest => (if value == first then 1 else 0) + equalAfter value rest

def manualPairs {A : Type} [BEq A] : List A → Nat
  | [] => 0
  | first :: rest => equalAfter first rest + manualPairs rest

theorem equalAfter_count {A : Type} [BEq A] [LawfulBEq A]
    (value : A) (entries : List A) : equalAfter value entries = entries.count value := by
  induction entries with
  | nil => rfl
  | cons first rest ih =>
      by_cases same : value = first
      · subst first; simp [equalAfter, ih, Nat.add_comm]
      · have reversed : first ≠ value := Ne.symm same
        simp [equalAfter, same, List.count_cons_of_ne reversed, ih]

theorem manualPairs_exact {A : Type} [BEq A] [LawfulBEq A] (entries : List A) :
    manualPairs entries = collisionPairs entries := by
  induction entries with
  | nil => rfl
  | cons first rest ih => simp [manualPairs, collisionPairs, equalAfter_count, ih]

def pairBudget : Nat → Nat
  | 0 => 0
  | n + 1 => n + pairBudget n

theorem manualPairs_budget {A : Type} [BEq A] [LawfulBEq A] (entries : List A) :
    manualPairs entries ≤ pairBudget entries.length := by
  induction entries with
  | nil => exact Nat.le_refl _
  | cons first rest ih =>
      simp only [manualPairs, List.length_cons, pairBudget, equalAfter_count]
      exact Nat.add_le_add List.count_le_length ih

structure Candidate where
  lineIndex : Nat
  ciphertext : List Byte
  collisionPairs : Nat
  deriving DecidableEq

def insert (value : Candidate) : List Candidate → List Candidate
  | [] => [value]
  | first :: rest =>
      if first.collisionPairs < value.collisionPairs then value :: first :: rest
      else first :: insert value rest

def Ordered (entries : List Candidate) : Prop :=
  entries.Pairwise (fun a b => b.collisionPairs ≤ a.collisionPairs)

def rankFrom : List Candidate → List Candidate → List Candidate
  | sorted, [] => sorted
  | sorted, first :: rest => rankFrom (insert first sorted) rest

def rank (entries : List Candidate) : List Candidate := rankFrom [] entries

def bucket (score : Nat) (entries : List Candidate) : List Candidate :=
  entries.filter (fun entry => entry.collisionPairs == score)

theorem insert_membership (entry value : Candidate) (entries : List Candidate) :
    entry ∈ insert value entries ↔ entry = value ∨ entry ∈ entries := by
  induction entries with
  | nil => simp [insert]
  | cons first rest ih =>
      by_cases before : first.collisionPairs < value.collisionPairs
      · simp only [insert, before, ↓reduceIte, List.mem_cons]
      · simp only [insert, before, ↓reduceIte, List.mem_cons, ih]
        exact or_left_comm

theorem insert_permutation (value : Candidate) (entries : List Candidate) :
    (insert value entries).Perm (value :: entries) := by
  induction entries with
  | nil => exact List.Perm.refl _
  | cons first rest ih =>
      by_cases before : first.collisionPairs < value.collisionPairs
      · simp only [insert, before, ↓reduceIte]; exact List.Perm.refl _
      · simp only [insert, before, ↓reduceIte]
        exact (List.Perm.cons first ih).trans (List.Perm.swap _ _ _)

theorem insert_ordered (value : Candidate) (entries : List Candidate) (ordered : Ordered entries) :
    Ordered (insert value entries) := by
  induction entries with
  | nil => simp [insert, Ordered]
  | cons first rest ih =>
      obtain ⟨head, tail⟩ := List.pairwise_cons.mp ordered
      by_cases before : first.collisionPairs < value.collisionPairs
      · simp only [insert, before, ↓reduceIte, Ordered, List.pairwise_cons]
        refine ⟨?_, head, tail⟩
        intro entry member
        rcases List.mem_cons.mp member with same | later
        · subst entry; omega
        · exact Nat.le_trans (head entry later) (Nat.le_of_lt before)
      · simp only [insert, before, ↓reduceIte, Ordered, List.pairwise_cons]
        refine ⟨?_, ih tail⟩
        intro entry member
        rcases (insert_membership entry value rest).1 member with same | later
        · subst entry; omega
        · exact head entry later

theorem bucket_below (score : Nat) (entries : List Candidate)
    (below : ∀ entry ∈ entries, entry.collisionPairs < score) : bucket score entries = [] := by
  apply List.filter_eq_nil_iff.mpr
  intro entry member
  have bound := below entry member
  simp only [beq_iff_eq]
  omega

theorem insert_bucket (score : Nat) (value : Candidate) (entries : List Candidate)
    (ordered : Ordered entries) :
    bucket score (insert value entries) =
      bucket score entries ++ (if value.collisionPairs = score then [value] else []) := by
  induction entries with
  | nil =>
      by_cases same : value.collisionPairs = score <;> simp [insert, bucket, same]
  | cons first rest ih =>
      obtain ⟨head, tail⟩ := List.pairwise_cons.mp ordered
      by_cases before : first.collisionPairs < value.collisionPairs
      · simp only [insert, before, ↓reduceIte]
        by_cases same : value.collisionPairs = score
        · have below : ∀ entry ∈ first :: rest, entry.collisionPairs < score := by
            intro entry member
            rcases List.mem_cons.mp member with equal | later
            · subst entry; omega
            · have bound := head entry later; omega
          have empty := bucket_below score (first :: rest) below
          have firstStep : bucket score (value :: first :: rest) =
              value :: bucket score (first :: rest) := by simp [bucket, same]
          rw [firstStep, empty, ite_eq_left same]
          rfl
        · simp [bucket, same]
      · simp only [insert, before, ↓reduceIte, bucket, List.filter_cons]
        have recursive := ih tail
        unfold bucket at recursive
        rw [recursive]
        by_cases firstSame : first.collisionPairs = score <;> simp [firstSame]

theorem rankFrom_permutation (initial entries : List Candidate) :
    (rankFrom initial entries).Perm (initial ++ entries) := by
  induction entries generalizing initial with
  | nil => simp only [rankFrom, List.append_nil]; exact List.Perm.refl _
  | cons first rest ih =>
      simp only [rankFrom]
      have move : ((first :: initial) ++ rest).Perm (initial ++ first :: rest) := by
        simp only [List.cons_append]
        exact List.perm_middle.symm
      exact (ih _).trans (((insert_permutation first initial).append_right rest).trans move)

theorem rankFrom_ordered (initial entries : List Candidate) (ordered : Ordered initial) :
    Ordered (rankFrom initial entries) := by
  induction entries generalizing initial with
  | nil => exact ordered
  | cons first rest ih => exact ih _ (insert_ordered first initial ordered)

theorem rankFrom_bucket (score : Nat) (initial entries : List Candidate) (ordered : Ordered initial) :
    bucket score (rankFrom initial entries) = bucket score initial ++ bucket score entries := by
  induction entries generalizing initial with
  | nil => simp [rankFrom, bucket]
  | cons first rest ih =>
      simp only [rankFrom]
      rw [ih _ (insert_ordered first initial ordered), insert_bucket score first initial ordered]
      by_cases same : first.collisionPairs = score <;> simp [bucket, same, List.append_assoc]

theorem rank_permutation (entries : List Candidate) : (rank entries).Perm entries :=
  rankFrom_permutation [] entries

theorem rank_ordered (entries : List Candidate) : Ordered (rank entries) :=
  rankFrom_ordered [] entries (by simp [Ordered])

theorem rank_stable (score : Nat) (entries : List Candidate) :
    bucket score (rank entries) = bucket score entries := by
  exact rankFrom_bucket score [] entries (by simp [Ordered])

theorem rank_length (entries : List Candidate) : (rank entries).length = entries.length :=
  (rank_permutation entries).length_eq

def insertComparisons (value : Candidate) : List Candidate → Nat
  | [] => 0
  | first :: rest =>
      if first.collisionPairs < value.collisionPairs then 1
      else 1 + insertComparisons value rest

theorem insert_comparisons_bound (value : Candidate) (entries : List Candidate) :
    insertComparisons value entries ≤ entries.length := by
  induction entries with
  | nil => exact Nat.le_refl _
  | cons first rest ih =>
      simp only [insertComparisons, List.length_cons]
      split <;> omega

def rankComparisonsFrom : List Candidate → List Candidate → Nat
  | _, [] => 0
  | initial, first :: rest =>
      insertComparisons first initial + rankComparisonsFrom (insert first initial) rest

theorem rank_comparisons_bound (initial entries : List Candidate) :
    rankComparisonsFrom initial entries ≤
      entries.length * initial.length + pairBudget entries.length := by
  induction entries generalizing initial with
  | nil => simp [rankComparisonsFrom, pairBudget]
  | cons first rest ih =>
      have count : (insert first initial).length = initial.length + 1 := by
        simpa only [List.length_cons, Nat.add_comm] using (insert_permutation first initial).length_eq
      have bound := Nat.add_le_add (insert_comparisons_bound first initial) (ih (insert first initial))
      rw [count, Nat.mul_add, Nat.mul_one] at bound
      simp only [rankComparisonsFrom, List.length_cons, pairBudget, Nat.add_mul, Nat.one_mul]
      omega

def fromBytes (row : String × Nat) (bytes : List Byte) : Candidate :=
  ⟨row.2, bytes, manualPairs (blocks16 bytes)⟩

def parseLine (row : String × Nat) : Option Candidate :=
  match decode row.1 with
  | none => none
  | some bytes => if bytes.length % 16 = 0 then some (fromBytes row bytes) else none

def parseAll : List (String × Nat) → Option (List Candidate)
  | [] => some []
  | row :: rest =>
      match parseLine row, parseAll rest with
      | some entry, some entries => some (entry :: entries)
      | _, _ => none

def positive (entries : List Candidate) : List Candidate :=
  entries.filter (fun entry => 0 < entry.collisionPairs)

def detect (lines : List String) : Option (List Candidate) :=
  (parseAll lines.zipIdx).map (fun entries => rank (positive entries))

def ValidLine (row : String × Nat) : Prop :=
  ∃ bytes, decode row.1 = some bytes ∧ bytes.length % 16 = 0

def ValidInput (lines : List String) : Prop := ∀ row ∈ lines.zipIdx, ValidLine row

theorem parseLine_valid (row : String × Nat) (valid : ValidLine row) :
    ∃ entry, parseLine row = some entry := by
  obtain ⟨bytes, decoded, aligned⟩ := valid
  exact ⟨fromBytes row bytes, by simp only [parseLine, decoded, aligned, ↓reduceIte]⟩

theorem parseLine_origin (row : String × Nat) (entry : Candidate)
    (parsed : parseLine row = some entry) :
    ∃ bytes, decode row.1 = some bytes ∧ bytes.length % 16 = 0 ∧ entry = fromBytes row bytes := by
  unfold parseLine at parsed
  cases decoding : decode row.1 with
  | none => simp [decoding] at parsed
  | some bytes =>
      simp only [decoding] at parsed
      split at parsed
      next aligned => exact ⟨bytes, rfl, aligned, (Option.some.inj parsed).symm⟩
      next invalid => contradiction

theorem parseAll_length (rows : List (String × Nat)) (entries : List Candidate)
    (parsed : parseAll rows = some entries) : entries.length = rows.length := by
  induction rows generalizing entries with
  | nil => have equal := Option.some.inj parsed; subst entries; rfl
  | cons row rest ih =>
      cases first : parseLine row <;> cases later : parseAll rest <;>
        simp only [parseAll, first, later, reduceCtorEq] at parsed
      next entry tail =>
        have equal := Option.some.inj parsed
        subst entries
        simp only [List.length_cons, ih tail later]

theorem parseAll_membership (rows : List (String × Nat)) (entries : List Candidate)
    (parsed : parseAll rows = some entries) (entry : Candidate) :
    entry ∈ entries ↔ ∃ row ∈ rows, parseLine row = some entry := by
  induction rows generalizing entries with
  | nil => have equal := Option.some.inj parsed; subst entries; simp
  | cons row rest ih =>
      cases first : parseLine row <;> cases later : parseAll rest <;>
        simp only [parseAll, first, later, reduceCtorEq] at parsed
      next value tail =>
        have equal := Option.some.inj parsed
        subst entries
        simp only [List.mem_cons, ih tail later, exists_eq_or_imp, first, Option.some.injEq]
        exact or_congr eq_comm Iff.rfl

theorem parseAll_rejection_iff (rows : List (String × Nat)) :
    parseAll rows = none ↔ ∃ row ∈ rows, parseLine row = none := by
  induction rows with
  | nil => simp [parseAll]
  | cons row rest ih =>
      cases first : parseLine row <;> cases later : parseAll rest <;>
        simp [parseAll, first, later, ← ih]

theorem parseAll_total (rows : List (String × Nat)) (valid : ∀ row ∈ rows, ValidLine row) :
    ∃ entries, parseAll rows = some entries := by
  cases parsed : parseAll rows with
  | some entries => exact ⟨entries, rfl⟩
  | none =>
      obtain ⟨row, member, rejected⟩ := (parseAll_rejection_iff rows).1 parsed
      obtain ⟨entry, returned⟩ := parseLine_valid row (valid row member)
      rw [returned] at rejected
      cases rejected

theorem detect_whole (lines : List String) (entries : List Candidate)
    (parsed : parseAll lines.zipIdx = some entries) :
    detect lines = some (rank (positive entries)) ∧
    Ordered (rank (positive entries)) ∧
    (rank (positive entries)).length ≤ lines.length ∧
    (∀ entry, entry ∈ rank (positive entries) ↔
      ∃ row ∈ lines.zipIdx, parseLine row = some entry ∧ 0 < entry.collisionPairs) ∧
    (∀ score, bucket score (rank (positive entries)) = bucket score (positive entries)) := by
  refine ⟨?_, rank_ordered _, ?_, ?_, fun score => rank_stable score _⟩
  · simp only [detect, parsed, Option.map_some]
  · calc
      (rank (positive entries)).length = (positive entries).length := rank_length _
      _ ≤ entries.length := List.length_filter_le _ _
      _ = lines.zipIdx.length := parseAll_length _ _ parsed
      _ = lines.length := List.length_zipIdx
  · intro entry
    rw [(rank_permutation _).mem_iff]
    simp only [positive, List.mem_filter, decide_eq_true_eq, parseAll_membership _ _ parsed]
    constructor
    · rintro ⟨⟨row, member, equal⟩, score⟩; exact ⟨row, member, equal, score⟩
    · rintro ⟨row, member, equal, score⟩; exact ⟨⟨row, member, equal⟩, score⟩

theorem returned_candidate_domain (lines : List String) (output : List Candidate)
    (returned : detect lines = some output) (entry : Candidate) (member : entry ∈ output) :
    ∃ text bytes, (text, entry.lineIndex) ∈ lines.zipIdx ∧
      decode text = some bytes ∧ entry.ciphertext = bytes ∧ bytes.length % 16 = 0 ∧
      entry.collisionPairs = collisionPairs (blocks16 bytes) ∧
      0 < entry.collisionPairs ∧ entry.collisionPairs ≤ pairBudget (bytes.length / 16) := by
  unfold detect at returned
  cases parsed : parseAll lines.zipIdx with
  | none => simp [parsed] at returned
  | some entries =>
      simp only [parsed, Option.map_some, Option.some.injEq] at returned
      subst output
      obtain ⟨row, origin, equal, score⟩ := ((detect_whole lines entries parsed).2.2.2.1 entry).1 member
      obtain ⟨bytes, decoded, aligned, formed⟩ := parseLine_origin row entry equal
      subst entry
      refine ⟨row.1, bytes, ?_, decoded, rfl, aligned, manualPairs_exact _, score, ?_⟩
      · exact origin
      · simpa only [fromBytes, blocks16, List.length_map, List.length_range] using
          manualPairs_budget (blocks16 bytes)

theorem detect_rejection_iff (lines : List String) :
    detect lines = none ↔ ∃ row ∈ lines.zipIdx, parseLine row = none := by
  simp only [detect, Option.map_eq_none_iff, parseAll_rejection_iff]

theorem detect_total (lines : List String) (valid : ValidInput lines) :
    ∃ output, detect lines = some output ∧ Ordered output ∧ output.length ≤ lines.length := by
  obtain ⟨entries, parsed⟩ := parseAll_total lines.zipIdx valid
  have whole := detect_whole lines entries parsed
  exact ⟨rank (positive entries), whole.1, whole.2.1, whole.2.2.1⟩

theorem detect_preserves_positive (lines : List String) (valid : ValidInput lines)
    (row : String × Nat) (member : row ∈ lines.zipIdx) (entry : Candidate)
    (parsedLine : parseLine row = some entry) (repeated : 0 < entry.collisionPairs) :
    ∃ output, detect lines = some output ∧ entry ∈ output := by
  obtain ⟨entries, parsed⟩ := parseAll_total lines.zipIdx valid
  have whole := detect_whole lines entries parsed
  exact ⟨rank (positive entries), whole.1, (whole.2.2.2.1 entry).2 ⟨row, member, parsedLine, repeated⟩⟩

theorem returned_head_maximal (lines : List String) (first : Candidate) (rest : List Candidate)
    (returned : detect lines = some (first :: rest)) :
    ∀ entry ∈ first :: rest, entry.collisionPairs ≤ first.collisionPairs := by
  unfold detect at returned
  cases parsed : parseAll lines.zipIdx with
  | none => simp [parsed] at returned
  | some entries =>
      simp only [parsed, Option.map_some, Option.some.injEq] at returned
      have ordered := rank_ordered (positive entries)
      rw [returned] at ordered
      intro entry member
      rcases List.mem_cons.mp member with equal | later
      · subst entry; exact Nat.le_refl _
      · exact (List.pairwise_cons.mp ordered).1 entry later

theorem detect_empty : detect [] = some [] := rfl

end Cryptopals.EcbLineRanking
