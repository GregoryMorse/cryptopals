import ConcreteLll62Result

set_option autoImplicit false

/-! Source-shaped extraction after the checked Challenge 62 LLL replay.
The hosts scan every reduced row and test a canonical private-key candidate
against the public point. The deterministic scan is separated from the
elliptic-group equality predicate, whose order/injectivity proof is separate. -/
namespace Cryptopals.ConcreteLll62Extractor

open LllRowReplay62 ConcreteLll62Result

def rowCandidate (q : Int) (row : Array Int) : Option Int :=
  if row.size = 22 && row[21]!.natAbs = q.natAbs then
    some ((if 0 < row[21]! then -row[20]! else row[20]!) % q)
  else none

theorem rowCandidate_canonical (q candidate : Int) (row : Array Int)
    (positive : 0 < q) (found : rowCandidate q row = some candidate) :
    0 ≤ candidate ∧ candidate < q := by
  by_cases shape : row.size = 22 && row[21]!.natAbs = q.natAbs
  · simp only [rowCandidate, shape, ite_true, Option.some.injEq] at found
    subst candidate
    exact ⟨Int.emod_nonneg _ (ne_of_gt positive),
      Int.emod_lt_of_pos _ positive⟩
  · simp [rowCandidate, shape] at found

def checkedRow (q : Int) (publicCheck : Int → Bool)
    (row : Array Int) : Option Int :=
  match rowCandidate q row with
  | some candidate => if publicCheck candidate then some candidate else none
  | none => none

def firstVerified (q : Int) (rows : Array (Array Int))
    (publicCheck : Int → Bool) : Option Int :=
  rows.toList.findSome? (checkedRow q publicCheck)

theorem checkedRow_sound (q candidate : Int) (publicCheck : Int → Bool)
    (row : Array Int) (found : checkedRow q publicCheck row = some candidate) :
    publicCheck candidate = true := by
  unfold checkedRow at found
  split at found
  · rename_i proposed rowEq
    by_cases accepted : publicCheck proposed = true
    · simp only [accepted, ite_true, Option.some.injEq] at found
      subst candidate
      exact accepted
    · simp only [Bool.not_eq_true] at accepted
      simp [accepted] at found
  · simp at found

theorem firstVerified_sound (q candidate : Int)
    (rows : Array (Array Int)) (publicCheck : Int → Bool)
    (found : firstVerified q rows publicCheck = some candidate) :
    publicCheck candidate = true := by
  unfold firstVerified at found
  obtain ⟨row, _, checked⟩ :=
    List.exists_of_findSome?_eq_some found
  exact checkedRow_sound q candidate publicCheck row checked

theorem firstVerified_isSome_of_row (q candidate : Int)
    (rows : Array (Array Int)) (publicCheck : Int → Bool)
    (index : Nat) (within : index < rows.size)
    (candidateAt : rowCandidate q rows[index]! = some candidate)
    (accepted : publicCheck candidate = true) :
    (firstVerified q rows publicCheck).isSome := by
  unfold firstVerified
  apply List.findSome?_isSome_iff.mpr
  have member : rows[index]! ∈ rows.toList := by
    rw [getElem!_pos rows index within]
    exact Array.getElem_mem_toList within
  refine ⟨rows[index]!, member, ?_⟩
  simp [checkedRow, candidateAt, accepted]

def officialRows : Array (Array Int) :=
  replay ConcreteLll62SourceBridge.hostBasis
    ConcreteLll62TraceGroup15.allSteps

theorem official_rows_size : officialRows.size = 22 := by
  unfold officialRows
  rw [← ConcreteLll62SourceBridge.receipt_input_eq_host_basis,
    ConcreteLll62TraceGroup15.correct]
  decide

theorem witness_row_candidate :
    rowCandidate ConcreteBiasedECDSA62.q witnessRow =
      some ConcreteBiasedECDSA62.d := by
  decide +kernel

theorem official_row_one_candidate :
    rowCandidate ConcreteBiasedECDSA62.q officialRows[1]! =
      some ConcreteBiasedECDSA62.d := by
  rw [show officialRows[1]! = witnessRow from
    host_basis_replay_witness_row]
  exact witness_row_candidate

theorem official_extractor_recovers
    (publicCheck : Int → Bool)
    (acceptsActual : publicCheck ConcreteBiasedECDSA62.d = true)
    (rejectsWrong : ∀ candidate, publicCheck candidate = true →
      candidate = ConcreteBiasedECDSA62.d) :
    firstVerified ConcreteBiasedECDSA62.q officialRows publicCheck =
      some ConcreteBiasedECDSA62.d := by
  have within : 1 < officialRows.size := by
    rw [official_rows_size]
    decide
  have foundSome := firstVerified_isSome_of_row ConcreteBiasedECDSA62.q
    ConcreteBiasedECDSA62.d officialRows publicCheck 1 within
    official_row_one_candidate
    acceptsActual
  cases result : firstVerified ConcreteBiasedECDSA62.q officialRows publicCheck with
  | none => simp [result] at foundSome
  | some candidate =>
      have accepted := firstVerified_sound _ _ _ _ result
      have equal := rejectsWrong candidate accepted
      simp only [equal]

end Cryptopals.ConcreteLll62Extractor
