import Solution3_17

set_option autoImplicit false
set_option Elab.async false

/-! Count the complete 256-value scans used by both hosts. A second
oracle call is made only at the last position and only for an initially
valid answer. The bound is independent of the intermediate bytes and of
every recovered-history state. It is conservative, not an expected cost. -/
namespace Cryptopals.PaddingOracleQueryBound

open PaddingOracle

noncomputable def rawMatches (intermediate known : Block) (position : Fin 16) :
    List FixedXor.Byte := by
  classical
  exact SingleByteXor.keys.filter (fun guess => decide
    (validSuffix (CBC.xorBlock intermediate (queryProbe known position guess))))

theorem raw_matches_length (intermediate known : Block) (position : Fin 16) :
    (rawMatches intermediate known position).length ≤ 256 := by
  classical
  have filtered := List.length_filter_le (fun guess => decide
    (validSuffix (CBC.xorBlock intermediate (queryProbe known position guess)))) SingleByteXor.keys
  simpa only [rawMatches,SingleByteXor.keys,List.length_ofFn] using filtered

noncomputable def positionQueries (intermediate known : Block) (position : Fin 16) : Nat :=
  SingleByteXor.keys.length+
    if position.val=15 then (rawMatches intermediate known position).length else 0

theorem position_queries_bound (intermediate known : Block) (position : Fin 16) :
    positionQueries intermediate known position ≤ 256+(if position.val=15 then 256 else 0) := by
  unfold positionQueries
  have bound := raw_matches_length intermediate known position
  simp only [SingleByteXor.keys,List.length_ofFn]
  by_cases last : position.val=15
  · simp only [last,ite_true]
    omega
  · simp only [last,ite_false]
    omega

noncomputable def blockQueries (intermediate : Block) (known : Nat → Block) : Nat → Nat
  | 0 => 0
  | remaining+1 => blockQueries intermediate known remaining+
      if valid : remaining<16 then positionQueries intermediate (known remaining) ⟨remaining,valid⟩ else 0

theorem partial_block_queries_bound (intermediate : Block) (known : Nat → Block)
    (remaining : Nat) (within : remaining ≤ 16) :
    blockQueries intermediate known remaining ≤ 256*remaining+(if 15<remaining then 256 else 0) := by
  induction remaining with
  | zero => simp [blockQueries]
  | succ remaining ih =>
      have valid : remaining<16 := by omega
      have previous := ih (by omega)
      have next := position_queries_bound intermediate (known remaining) ⟨remaining,valid⟩
      simp only [blockQueries,valid,↓reduceDIte]
      change blockQueries intermediate known remaining+
        positionQueries intermediate (known remaining) ⟨remaining,valid⟩ ≤ _
      by_cases last : remaining=15
      · subst remaining
        simp at previous next ⊢
        omega
      · have earlier : remaining<15 := by omega
        simp only [show ¬15<remaining from by omega,show ¬15<remaining+1 from by omega,
          show ¬remaining=15 from last,ite_false] at previous next ⊢
        omega

theorem complete_block_queries_bound (intermediate : Block) (known : Nat → Block) :
    blockQueries intermediate known 16 ≤ 4352 :=
  partial_block_queries_bound intermediate known 16 (by decide)

theorem block_recovery_with_queries (intermediate : Block) (known : Nat → Block) :
    recoverRemaining intermediate 16 (Vector.replicate 16 0)=some intermediate ∧
      blockQueries intermediate known 16 ≤ 4352 :=
  ⟨complete_block_recovery intermediate,complete_block_queries_bound intermediate known⟩

noncomputable def cbcQueries (key : Block) : List Block → (Nat → Nat → Block) → Nat
  | [], _ => 0
  | first::rest, known => blockQueries (AES128.decrypt key first) (known 0) 16+
      cbcQueries key rest (fun index => known (index+1))

theorem cbc_queries_bound (key : Block) (ciphertext : List Block) (known : Nat → Nat → Block) :
    cbcQueries key ciphertext known ≤ 4352*ciphertext.length := by
  induction ciphertext generalizing known with
  | nil => simp [cbcQueries]
  | cons first rest ih =>
      have head := complete_block_queries_bound (AES128.decrypt key first) (known 0)
      have tail := ih (fun index => known (index+1))
      simp only [cbcQueries,List.length_cons]
      omega

theorem cbc_recovery_with_queries (key iv : Block) (ciphertext : List Block)
    (known : Nat → Nat → Block) :
    recoverCBC key iv ciphertext=some (CBC.decrypt key iv ciphertext) ∧
      cbcQueries key ciphertext known ≤ 4352*ciphertext.length :=
  ⟨recover_cbc_exact key iv ciphertext,cbc_queries_bound key ciphertext known⟩

theorem keys_nodup : SingleByteXor.keys.Nodup := by decide +kernel

theorem filter_singleton (accepts : FixedXor.Byte → Bool) (correct : FixedXor.Byte)
    (candidates : List FixedXor.Byte) (unique : ∀ guess, accepts guess=true ↔ guess=correct)
    (nodup : candidates.Nodup) (present : correct ∈ candidates) :
    candidates.filter accepts=[correct] := by
  induction candidates with
  | nil => simp at present
  | cons first rest ih =>
      have distinct := List.nodup_cons.mp nodup
      by_cases same : first=correct
      · subst first
        have empty : rest.filter accepts=[] := by
          apply List.filter_eq_nil_iff.mpr
          intro guess member accepted
          have equal := (unique guess).mp accepted
          exact distinct.1 (equal ▸ member)
        simp [(unique correct).mpr rfl,empty]
      · have rejected : accepts first=false := by
          cases answer : accepts first with
          | false => rfl
          | true => exact False.elim (same ((unique first).mp answer))
        have later : correct ∈ rest := (List.mem_cons.mp present).resolve_left (Ne.symm same)
        simp [rejected,ih distinct.2 later]

theorem confirmed_matches_exact (intermediate known : Block) (position : Fin 16)
    (suffix : ∀ index : Fin 16, position.val<index.val → known[index.val]=intermediate[index.val]) :
    SingleByteXor.keys.filter (oracleAccept intermediate known position)=
      [intermediate[position.val] ^^^ paddingByte position] :=
  filter_singleton _ _ _ (fun guess => oracle_accept_iff intermediate known position guess suffix)
    keys_nodup (SingleByteXor.all_keys _)

theorem collected_intermediate_exact (intermediate known : Block) (position : Fin 16)
    (suffix : ∀ index : Fin 16, position.val<index.val → known[index.val]=intermediate[index.val]) :
    ((SingleByteXor.keys.filter (oracleAccept intermediate known position)).map
      (fun guess => guess ^^^ paddingByte position))=[intermediate[position.val]] := by
  rw [confirmed_matches_exact intermediate known position suffix]
  simp [FixedXor.xor_twice]

end Cryptopals.PaddingOracleQueryBound
