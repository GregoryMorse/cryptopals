import CompressionRank

set_option autoImplicit false
set_option Elab.async false

namespace Cryptopals.CompressionBeam

open CompressionMinima

abbrev Byte := BitVec 8
abbrev Word := List Byte

variable {σ : Type} [LinearOrder σ]

def extend (alphabet : List Byte) (beam : List Word) : List Word :=
  beam.flatMap fun word => alphabet.map fun letter => word ++ [letter]

theorem extension_membership (alphabet : List Byte) (beam : List Word) (word : Word) :
    word ∈ extend alphabet beam ↔ ∃ prefixWord ∈ beam, ∃ letter ∈ alphabet, word = prefixWord ++ [letter] := by
  constructor
  · intro member
    obtain ⟨prefixWord, present, mapped⟩ := List.mem_flatMap.mp member
    obtain ⟨letter, included, same⟩ := List.mem_map.mp mapped
    exact ⟨prefixWord, present, letter, included, same.symm⟩
  · rintro ⟨prefixWord, present, letter, included, same⟩
    exact List.mem_flatMap.mpr ⟨prefixWord, present, List.mem_map.mpr ⟨letter, included, same.symm⟩⟩

theorem extension_length (alphabet : List Byte) (beam : List Word) :
    (extend alphabet beam).length = beam.length * alphabet.length := by
  induction beam with
  | nil => simp [extend]
  | cons first rest ih =>
      simpa only [extend, List.flatMap_cons, List.length_append, List.length_map, List.length_cons,
        Nat.add_mul, Nat.one_mul, Nat.add_comm alphabet.length] using congrArg (alphabet.length + ·) ih

theorem extension_width (alphabet : List Byte) (beam : List Word) (width : Nat)
    (uniform : ∀ word ∈ beam, word.length = width) :
    ∀ word ∈ extend alphabet beam, word.length = width + 1 := by
  intro word member
  obtain ⟨prior, present, letter, _, same⟩ := (extension_membership alphabet beam word).mp member
  rw [same]
  simp [uniform prior present]

theorem extension_nonempty (alphabet : List Byte) (beam : List Word)
    (letters : alphabet ≠ []) (prefixes : beam ≠ []) : extend alphabet beam ≠ [] := by
  cases alphabet with
  | nil => contradiction
  | cons first rest => cases beam with
    | nil => contradiction
    | cons prior later => simp [extend]

def step (score : Word → σ) (cap : Nat) (alphabet : List Byte) (beam : List Word) : List Word :=
  reference score cap (extend alphabet beam)

def runFrom (score : Word → σ) (cap : Nat) (alphabet : List Byte) : Nat → List Word → List Word
  | 0, beam => beam
  | count + 1, beam => runFrom score cap alphabet count (step score cap alphabet beam)

def run (score : Word → σ) (cap : Nat) (alphabet : List Byte) (count : Nat) : List Word :=
  runFrom score cap alphabet count [[]]

theorem run_from_add (score : Word → σ) (cap : Nat) (alphabet : List Byte)
    (first second : Nat) (beam : List Word) :
    runFrom score cap alphabet (first + second) beam =
      runFrom score cap alphabet second (runFrom score cap alphabet first beam) := by
  induction first generalizing beam with
  | zero => simp [runFrom]
  | succ first ih => simpa only [Nat.succ_add, runFrom] using ih (step score cap alphabet beam)

theorem run_succ (score : Word → σ) (cap : Nat) (alphabet : List Byte) (count : Nat) :
    run score cap alphabet (count + 1) = step score cap alphabet (run score cap alphabet count) := by
  simpa only [run, runFrom] using run_from_add score cap alphabet count 1 [[]]

theorem run_width (score : Word → σ) (cap : Nat) (alphabet : List Byte) (count : Nat) :
    ∀ word ∈ run score cap alphabet count, word.length = count := by
  induction count with
  | zero => simp [run, runFrom]
  | succ count ih =>
      rw [run_succ]
      intro word member
      have extended := (reference_minimum score cap _ word member).1
      exact extension_width alphabet _ count ih word extended

theorem step_bound (score : Word → σ) (cap : Nat) (alphabet : List Byte) (beam : List Word) :
    (step score cap alphabet beam).length ≤ cap := reference_length score cap _

theorem run_bound (score : Word → σ) (cap : Nat) (alphabet : List Byte) (count : Nat) (positive : 0 < count) :
    (run score cap alphabet count).length ≤ cap := by
  cases count with
  | zero => omega
  | succ count => rw [run_succ]; exact step_bound score cap alphabet _

theorem step_nonempty (score : Word → σ) (cap : Nat) (positive : 0 < cap)
    (alphabet : List Byte) (beam : List Word) (letters : alphabet ≠ []) (prefixes : beam ≠ []) :
    step score cap alphabet beam ≠ [] := by
  intro empty
  have missing := (reference_empty_iff score cap positive _).mp empty
  exact extension_nonempty alphabet beam letters prefixes missing

theorem run_nonempty (score : Word → σ) (cap : Nat) (positive : 0 < cap)
    (alphabet : List Byte) (letters : alphabet ≠ []) (count : Nat) :
    run score cap alphabet count ≠ [] := by
  induction count with
  | zero => simp [run, runFrom]
  | succ count ih => rw [run_succ]; exact step_nonempty score cap positive alphabet _ letters ih

def queryCost (score : Word → σ) (cap : Nat) (alphabet : List Byte) (alignments : Nat) :
    Nat → List Word → Nat
  | 0, _ => 0
  | count + 1, beam => (extend alphabet beam).length * alignments +
      queryCost score cap alphabet alignments count (step score cap alphabet beam)

theorem query_cost_bound (score : Word → σ) (cap : Nat) (alphabet : List Byte) (alignments count : Nat)
    (beam : List Word) (bounded : beam.length ≤ cap) :
    queryCost score cap alphabet alignments count beam ≤ count * (cap * alphabet.length * alignments) := by
  induction count generalizing beam with
  | zero => simp [queryCost]
  | succ count ih =>
      have head := Nat.mul_le_mul_right alignments (Nat.mul_le_mul_right alphabet.length bounded)
      have tail := ih (step score cap alphabet beam) (step_bound score cap alphabet beam)
      simp only [queryCost, extension_length, Nat.succ_mul]
      exact (Nat.add_le_add head tail).trans_eq (Nat.add_comm _ _)

theorem source_query_cap (score : Word → σ) (alphabet : List Byte) (letters : alphabet.length = 65)
    (count : Nat) : queryCost score 8 alphabet 65 count [[]] ≤ count * 33800 := by
  have bound := query_cost_bound score 8 alphabet 65 count [[]] (by simp)
  simpa only [letters] using bound

def recover (score : Word → σ) (cap : Nat) (alphabet : List Byte) (length : Nat) : Option Word :=
  if 0 < length then match run score cap alphabet length with
    | [word] => some word
    | _ => none
  else none

theorem recover_success_iff (score : Word → σ) (cap : Nat) (alphabet : List Byte) (length : Nat) (word : Word) :
    recover score cap alphabet length = some word ↔
      0 < length ∧ run score cap alphabet length = [word] := by
  unfold recover
  by_cases positive : 0 < length
  · rw [ite_eq_left positive]
    cases computed : run score cap alphabet length with
    | nil => simp
    | cons first rest => cases rest with
      | nil => simp [eq_comm, positive]
      | cons next later => simp
  · simp [positive]

theorem recover_rejects_empty (score : Word → σ) (cap : Nat) (alphabet : List Byte) (length : Nat)
    (empty : run score cap alphabet length = []) : recover score cap alphabet length = none := by
  simp [recover, empty]

theorem recover_rejects_tie (score : Word → σ) (cap : Nat) (alphabet : List Byte) (length : Nat)
    (first second : Word) (later : List Word)
    (tie : run score cap alphabet length = first :: second :: later) :
    recover score cap alphabet length = none := by simp [recover, tie]

structure StageCertificate (σ : Type) where
  before : List Word
  after : List Word
  claimed : σ

/-- Re-evaluate every score and the earlier-minimum rank on the complete
ordered extension. The certificate never assumes the target survives. -/
def checkStage (score : Word → σ) (cap : Nat) (alphabet : List Byte) (beam : List Word)
    (target : Word) (certificate : StageCertificate σ) : Bool :=
  decide (extend alphabet beam = certificate.before ++ target :: certificate.after ∧
    target ∉ certificate.before ∧ certificate.claimed = score target ∧
    (∀ candidate ∈ extend alphabet beam, certificate.claimed ≤ score candidate) ∧
    (atScore score certificate.claimed certificate.before).length < cap)

theorem checked_stage_sound (score : Word → σ) (cap : Nat) (alphabet : List Byte) (beam : List Word)
    (target : Word) (certificate : StageCertificate σ)
    (accepted : checkStage score cap alphabet beam target certificate = true) :
    target ∈ step score cap alphabet beam := by
  have known := of_decide_eq_true accepted
  change extend alphabet beam = certificate.before ++ target :: certificate.after ∧
    target ∉ certificate.before ∧ certificate.claimed = score target ∧
    (∀ candidate ∈ extend alphabet beam, certificate.claimed ≤ score candidate) ∧
    (atScore score certificate.claimed certificate.before).length < cap at known
  unfold step
  rw [known.1]
  apply (reference_membership_at_first score certificate.before certificate.after target cap known.2.1).mpr
  constructor
  · intro candidate present
    have lower := known.2.2.2.1 candidate (known.1.symm ▸ present)
    simpa only [known.2.2.1] using lower
  · simpa only [known.2.2.1] using known.2.2.2.2

def checkTrace (score : Word → σ) (cap : Nat) (alphabet : List Byte) (target : Word)
    (depth : Nat) (beam : List Word) : List (StageCertificate σ) → Bool
  | [] => decide (depth = target.length ∧ beam.length = 1)
  | certificate :: rest => if depth < target.length then
      checkStage score cap alphabet beam (target.take (depth + 1)) certificate &&
        checkTrace score cap alphabet target (depth + 1) (step score cap alphabet beam) rest
      else false

theorem singleton_of_member (beam : List Word) (target : Word) (member : target ∈ beam) (single : beam.length = 1) :
    beam = [target] := by
  obtain ⟨word, same⟩ := List.length_eq_one_iff.mp single
  subst beam
  have equal : target = word := by simpa using member
  rw [equal]

theorem checked_trace_sound (score : Word → σ) (cap : Nat) (alphabet : List Byte) (target : Word)
    (depth : Nat) (beam : List Word) (certificates : List (StageCertificate σ))
    (current : target.take depth ∈ beam)
    (accepted : checkTrace score cap alphabet target depth beam certificates = true) :
    depth + certificates.length = target.length ∧
      runFrom score cap alphabet certificates.length beam = [target] := by
  induction certificates generalizing depth beam with
  | nil =>
      have known := of_decide_eq_true accepted
      change depth = target.length ∧ beam.length = 1 at known
      have present : target ∈ beam := by simpa only [known.1, List.take_length] using current
      exact ⟨by simpa using known.1, singleton_of_member beam target present known.2⟩
  | cons certificate rest ih =>
      by_cases within : depth < target.length
      · simp only [checkTrace, within, ite_true, Bool.and_eq_true] at accepted
        have next := checked_stage_sound score cap alphabet beam (target.take (depth + 1)) certificate accepted.1
        have tail := ih (depth + 1) (step score cap alphabet beam) next accepted.2
        exact ⟨by simp only [List.length_cons]; omega, tail.2⟩
      · simp [checkTrace, within] at accepted

theorem checked_trace_prefixes (score : Word → σ) (cap : Nat) (alphabet : List Byte) (target : Word)
    (depth : Nat) (beam : List Word) (certificates : List (StageCertificate σ))
    (current : target.take depth ∈ beam)
    (accepted : checkTrace score cap alphabet target depth beam certificates = true) :
    ∀ index ≤ certificates.length,
      target.take (depth + index) ∈ runFrom score cap alphabet index beam := by
  induction certificates generalizing depth beam with
  | nil =>
      intro index within
      have zero : index = 0 := by simpa using within
      simpa [zero, runFrom] using current
  | cons certificate rest ih =>
      have within : depth < target.length := by
        by_cases yes : depth < target.length
        · exact yes
        · simp [checkTrace, yes] at accepted
      simp only [checkTrace, within, ite_true, Bool.and_eq_true] at accepted
      have next := checked_stage_sound score cap alphabet beam (target.take (depth + 1)) certificate accepted.1
      have tail := ih (depth + 1) (step score cap alphabet beam) next accepted.2
      intro index covered
      cases index with
      | zero => simpa [runFrom] using current
      | succ index =>
          have previous : index ≤ rest.length := by simp only [List.length_cons] at covered; omega
          simpa only [runFrom, Nat.add_assoc, Nat.add_comm 1 index] using tail index previous

def checkCertificate (score : Word → σ) (cap : Nat) (alphabet : List Byte)
    (target : Word) (certificates : List (StageCertificate σ)) : Bool :=
  decide (0 < target.length) && checkTrace score cap alphabet target 0 [[]] certificates

theorem certificate_recovers (score : Word → σ) (cap : Nat) (alphabet : List Byte)
    (target : Word) (certificates : List (StageCertificate σ))
    (accepted : checkCertificate score cap alphabet target certificates = true) :
    recover score cap alphabet target.length = some target := by
  have checked : decide (0 < target.length) = true ∧
      checkTrace score cap alphabet target 0 [[]] certificates = true := by
    simpa only [checkCertificate, Bool.and_eq_true] using accepted
  have positive : 0 < target.length := of_decide_eq_true checked.1
  have completed := checked_trace_sound score cap alphabet target 0 [[]] certificates (by simp) checked.2
  have count : certificates.length = target.length := by simpa using completed.1
  apply (recover_success_iff score cap alphabet target.length target).mpr
  exact ⟨positive, by simpa only [run, count] using completed.2⟩

end Cryptopals.CompressionBeam
