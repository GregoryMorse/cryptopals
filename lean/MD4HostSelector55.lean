import MD4WangExecutableSuccess55

set_option autoImplicit false
set_option maxHeartbeats 1800000

/-! The source selector restores m11/m15 and cached b3 after a rejected
trial. Its cached second-round prefix through d8 is unchanged. This
justifies independent indexed trials and the host's two-step c8/b8
recomputation, including complete exhaustion of the finite 19-bit scan. -/
namespace Cryptopals.MD4HostSelector55

open MD4ModificationCore MD4SecondRound55 MD4NaitoThird55 MD4NaitoSearch55

abbrev Word := BitVec 32
abbrev Block := Vector Word 16

def restore (original changed : Block) : Block :=
  rewriteWord (rewriteWord changed ⟨0,by decide⟩ ⟨11,by decide⟩ original[11])
    ⟨0,by decide⟩ ⟨15,by decide⟩ original[15]

theorem restore_trial (block : Block) (index : Nat) : restore block (trial block index)=block := by
  rw [trial_matches_direct_mask]
  apply Vector.ext
  intro word within
  by_cases m11 : word=11
  · simp [restore,rewriteWord,MD4.wordIndex,m11]
  · by_cases m15 : word=15
    · simp [restore,rewriteWord,MD4.wordIndex,m15]
    · simpa [restore,rewriteWord,MD4.wordIndex,Vector.getElem_set,m11,m15,Ne.symm m11,Ne.symm m15] using
        naito_candidate_keeps_other_word block (maskOfBits (selectedInputBits index)) ⟨word,within⟩ m11 m15

theorem trial_preserves_second_prefix14 (block : Block) (index : Nat)
    (sameFirst : firstRoundPrefix MD4.initial (trial block index) 16=firstRoundPrefix MD4.initial block 16) :
    secondPrefix (trial block index) 14=secondPrefix block 14 := by
  apply second_prefix_eq_of_same_first_and_words _ _ 14 sameFirst
  intro step within
  have earlier : step<14 := by omega
  have frame (word : Fin 16) (not11 : word.val≠11) (not15 : word.val≠15) :
      (trial block index)[word.val]=block[word.val] := by
    rw [trial_matches_direct_mask]
    exact naito_candidate_keeps_other_word _ _ word not11 not15
  interval_cases step <;>
    first
    | simpa [inputWord,MD4.wordIndex] using frame ⟨0,by decide⟩ (by decide) (by decide)
    | simpa [inputWord,MD4.wordIndex] using frame ⟨4,by decide⟩ (by decide) (by decide)
    | simpa [inputWord,MD4.wordIndex] using frame ⟨8,by decide⟩ (by decide) (by decide)
    | simpa [inputWord,MD4.wordIndex] using frame ⟨12,by decide⟩ (by decide) (by decide)
    | simpa [inputWord,MD4.wordIndex] using frame ⟨1,by decide⟩ (by decide) (by decide)
    | simpa [inputWord,MD4.wordIndex] using frame ⟨5,by decide⟩ (by decide) (by decide)
    | simpa [inputWord,MD4.wordIndex] using frame ⟨9,by decide⟩ (by decide) (by decide)
    | simpa [inputWord,MD4.wordIndex] using frame ⟨13,by decide⟩ (by decide) (by decide)
    | simpa [inputWord,MD4.wordIndex] using frame ⟨2,by decide⟩ (by decide) (by decide)
    | simpa [inputWord,MD4.wordIndex] using frame ⟨6,by decide⟩ (by decide) (by decide)
    | simpa [inputWord,MD4.wordIndex] using frame ⟨10,by decide⟩ (by decide) (by decide)
    | simpa [inputWord,MD4.wordIndex] using frame ⟨14,by decide⟩ (by decide) (by decide)
    | simpa [inputWord,MD4.wordIndex] using frame ⟨3,by decide⟩ (by decide) (by decide)
    | simpa [inputWord,MD4.wordIndex] using frame ⟨7,by decide⟩ (by decide) (by decide)

def cachedSecondRound (block : Block) (index : Nat) : MD4.State :=
  let changed := trial block index
  MD4.roundStep (MD4.roundStep (secondPrefix block 14) 1 14 changed) 1 15 changed

theorem cached_second_round_eq_full (block : Block) (index : Nat)
    (sameFirst : firstRoundPrefix MD4.initial (trial block index) 16=firstRoundPrefix MD4.initial block 16) :
    cachedSecondRound block index=secondPrefix (trial block index) 16 := by
  have priorState := trial_preserves_second_prefix14 block index sameFirst
  change MD4.roundStep (MD4.roundStep (secondPrefix block 14) 1 14 (trial block index)) 1 15 (trial block index)=
    MD4.roundStep (MD4.roundStep (secondPrefix (trial block index) 14) 1 14 (trial block index)) 1 15 (trial block index)
  rw [priorState]

def hostScan (block : Block) : List Nat → Block → Option (Nat×Block)
  | [], _ => none
  | index::rest, baseline =>
    let changed := trial baseline index
    if tailAccepted changed then some (index,changed)
    else hostScan block rest (restore block changed)

theorem host_scan_eq_search (block : Block) (indices : List Nat) :
    hostScan block indices block=(firstPassing block indices).map fun index => (index,trial block index) := by
  induction indices with
  | nil => rfl
  | cons index rest ih =>
    by_cases passed : tailAccepted (trial block index)=true
    · simp only [hostScan,firstPassing,passed,ite_true,Option.map_some]
    · have failed : tailAccepted (trial block index)=false := Bool.eq_false_iff.mpr passed
      simp only [hostScan,firstPassing,failed,Bool.false_eq_true,ite_false,restore_trial]
      exact ih

def hostSelection (block : Block) : Option (Nat×Block) :=
  if tailAccepted block then some (0,block) else hostScan block searchIndices block

theorem host_selection_eq_model (block : Block) : hostSelection block=selectCandidate block := by
  simp only [hostSelection,selectCandidate,host_scan_eq_search,search]

theorem host_scan_exhausts_iff (block : Block) (indices : List Nat) :
    hostScan block indices block=none ↔ ∀ index∈indices,tailAccepted (trial block index)=false := by
  rw [host_scan_eq_search]
  induction indices with
  | nil => simp [firstPassing]
  | cons index rest ih =>
    by_cases passed : tailAccepted (trial block index)=true
    · simp [firstPassing,passed]
    · have failed : tailAccepted (trial block index)=false := Bool.eq_false_iff.mpr passed
      simpa only [firstPassing,failed,Bool.false_eq_true,ite_false,List.mem_cons,forall_eq_or_imp,and_true,true_and] using ih

end Cryptopals.MD4HostSelector55
