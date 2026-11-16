import Solution4_31
import Solution4_32

set_option autoImplicit false

/-! A public-length scan. Each row first caches all 256 scores, so ranking
an incumbent does not make additional oracle observations. Hidden tags
occur only in interpretation and correctness theorems. -/
namespace Cryptopals.TimingEntry
open FixedXor SingleByteXor HMACTiming NoisyTiming

def scoreRow (score : Byte → Int) : Vector Int 256 :=
  Vector.ofFn fun i => score (BitVec.ofFin i)

theorem score_row_lookup (score : Byte → Int) (candidate : Byte) :
    (scoreRow score)[candidate.toFin.val]'candidate.toFin.isLt = score candidate := by
  rw [scoreRow, Vector.getElem_ofFn]

theorem score_row_size (score : Byte → Int) : (scoreRow score).size = 256 := by
  simp

def bestCached (score : Byte → Int) : Byte :=
  let row := scoreRow score
  best (fun candidate => row[candidate.toFin.val]'candidate.toFin.isLt) 0 keys

theorem best_cached_eq (score : Byte → Int) : bestCached score = best score 0 keys := by
  have same : (fun candidate : Byte => (scoreRow score)[candidate.toFin.val]'candidate.toFin.isLt) = score := by
    funext candidate
    exact score_row_lookup score candidate
  dsimp only [bestCached]
  rw [same]

def recover (score : List Byte → Byte → Int) : Nat → List Byte → List Byte
  | 0, known => known
  | remaining + 1, known =>
      recover score remaining (known ++ [bestCached (score known)])

def decision (verify : List Byte → Bool) (score : List Byte → Byte → Int)
    (size : Nat) : Option (List Byte) :=
  let candidate := recover score size []
  if verify candidate then some candidate else none

def hostDecision (verify : List Byte → Bool) (score : List Byte → Byte → Int)
    (size : Nat) (early : Option (List Byte)) : Option (List Byte) :=
  match early with
  | none => decision verify score size
  | some candidate => if verify candidate then some candidate else decision verify score size

theorem recover_length (score : List Byte → Byte → Int) (count : Nat) (known : List Byte) :
    (recover score count known).length = known.length + count := by
  induction count generalizing known with
  | zero => simp [recover]
  | succ count ih => simp [recover, ih, Nat.add_assoc, Nat.add_comm]

theorem public_count_agrees_with_ghost (score : List Byte → Byte → Int) (known remaining : List Byte) :
    recover score remaining.length known = recoverByScores score known remaining := by
  induction remaining generalizing known with
  | nil => rfl
  | cons byte rest ih =>
    simp only [List.length_cons, recover, best_cached_eq, recoverByScores]
    exact ih _

theorem decision_agrees_with_verified_model (verify : List Byte → Bool)
    (score : List Byte → Byte → Int) (expected : List Byte)
    (honest : ∀ candidate, verify candidate = true ↔ candidate = expected) :
    decision verify score expected.length = oneAttemptDecision expected score := by
  simp only [decision, oneAttemptDecision, public_count_agrees_with_ghost, honest]
  split <;> simp_all

theorem decision_sound (verify : List Byte → Bool) (score : List Byte → Byte → Int)
    (size : Nat) (expected answer : List Byte)
    (honest : ∀ candidate, verify candidate = true ↔ candidate = expected)
    (found : decision verify score size = some answer) : answer = expected := by
  by_cases accepted : verify (recover score size []) = true
  · simp only [decision, accepted, ↓reduceIte, Option.some.injEq] at found
    exact found.symm.trans ((honest _).mp accepted)
  · simp [decision, accepted] at found

theorem host_decision_sound (verify : List Byte → Bool) (score : List Byte → Byte → Int)
    (size : Nat) (early : Option (List Byte)) (expected answer : List Byte)
    (honest : ∀ candidate, verify candidate = true ↔ candidate = expected)
    (found : hostDecision verify score size early = some answer) : answer = expected := by
  cases early with
  | none => exact decision_sound verify score size expected answer honest found
  | some candidate =>
    by_cases accepted : verify candidate = true
    · simp only [hostDecision, accepted, ↓reduceIte, Option.some.injEq] at found
      exact found.symm.trans ((honest candidate).mp accepted)
    · simp only [hostDecision, accepted] at found
      exact decision_sound verify score size expected answer honest found

def idealScore (oracle : List Byte → Int) (size : Nat) (known : List Byte) (candidate : Byte) : Int :=
  oracle (known ++ candidate :: List.replicate (size - (known.length + 1)) 0)

theorem ideal_agrees_with_model (oracle : List Byte → Int) (size : Nat)
    (expected known remaining : List Byte) (baseline delay : Nat)
    (honest : ∀ candidate, oracle candidate = (elapsed expected candidate baseline delay : Int))
    (lengths : size = known.length + remaining.length) :
    recover (idealScore oracle size) remaining.length known =
      recoverIdeal expected baseline delay known remaining := by
  induction remaining generalizing known with
  | nil => rfl
  | cons byte rest ih =>
    have tailLength : size - (known.length + 1) = rest.length := by
      simp only [List.length_cons] at lengths
      omega
    have row : idealScore oracle size known =
        (fun candidate => (elapsed expected (known ++ candidate :: List.replicate rest.length 0) baseline delay : Int)) := by
      funext candidate
      simp only [idealScore, honest, tailLength]
    simp only [List.length_cons, recover, best_cached_eq, recoverIdeal, row]
    apply ih
    simp only [List.length_append, List.length_cons, List.length_nil] at *
    omega

theorem ideal_complete (oracle : List Byte → Int) (verify : List Byte → Bool) (size : Nat)
    (expected : List Byte) (baseline delay : Nat) (positive : 0 < delay)
    (timing : ∀ candidate, oracle candidate = (elapsed expected candidate baseline delay : Int))
    (verification : ∀ candidate, verify candidate = true ↔ candidate = expected)
    (lengths : size = expected.length) :
    decision verify (idealScore oracle size) size = some expected := by
  have recovered : recover (idealScore oracle size) size [] = expected := by
    rw [lengths]
    rw [ideal_agrees_with_model oracle expected.length expected [] expected baseline delay timing (by simp)]
    exact (ideal_recovery_verified expected baseline delay positive).1
  simp only [decision, recovered, (verification expected).mpr rfl, ↓reduceIte]

def fullScanQueries (size : Nat) : Nat := 256 * size + 1

theorem scan_queries_agree (expected : List Byte) :
    fullScanQueries expected.length = idealFullScanQueries expected :=
  (ideal_full_scan_queries expected).symm

theorem twenty_byte_scan_queries : fullScanQueries 20 = 5121 := by decide

theorem noisy_twenty_byte_queries : cappedQueries 1025 1 20 = 10496001 := by decide

end Cryptopals.TimingEntry
