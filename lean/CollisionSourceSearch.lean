import CollisionCounterEncoding
import CollisionCacheRepresentation
import Mathlib.Data.Fintype.Prod

set_option autoImplicit false
set_option Elab.async false

namespace Cryptopals.CollisionSourceSearch

open CollisionCacheRepresentation

variable {Input Output Key : Type} [DecidableEq Output] [DecidableEq Key]

def indexedSearch (encode : Output → Key) (leftMap rightMap : Input → Output)
    (lefts rights : List Input) : FiniteCrossSearch.Report Input Input :=
  let table := buildCache (fun _ => none) (lefts.map fun value => (value, encode (leftMap value)))
  let result := crossScan rightMap (fun output => table (encode output)) rights
  ⟨result.hit, lefts.length + result.calls⟩

theorem indexed_search_equivalent (encode : Output → Key) (injective : Function.Injective encode)
    (leftMap rightMap : Input → Output) (lefts rights : List Input) :
    indexedSearch encode leftMap rightMap lefts rights =
      FiniteCrossSearch.search leftMap rightMap lefts rights := by
  have same := cross_scan_equivalent rightMap
    (fun output => buildCache (fun _ => none)
      (lefts.map fun value => (value, encode (leftMap value))) (encode output))
    (lefts.map fun value => (value, leftMap value)) rights (by
      intro output
      have equal := indexed_cache_equivalent encode injective
        (lefts.map fun value => (value, leftMap value)) output
      simpa only [List.map_map, Function.comp_def] using equal)
  exact congrArg (fun result : FiniteCrossSearch.Report Input Input =>
    (⟨result.hit, lefts.length + result.calls⟩ : FiniteCrossSearch.Report Input Input)) same

theorem indexed_search_bound (encode : Output → Key) (injective : Function.Injective encode)
    (leftMap rightMap : Input → Output) (lefts rights : List Input) :
    (indexedSearch encode leftMap rightMap lefts rights).calls ≤ lefts.length + rights.length := by
  rw [indexed_search_equivalent encode injective]
  exact FiniteCrossSearch.search_calls_bound leftMap rightMap lefts rights

theorem indexed_search_sound (encode : Output → Key) (injective : Function.Injective encode)
    (leftMap rightMap : Input → Output) (lefts rights : List Input) (left right : Input)
    (found : (indexedSearch encode leftMap rightMap lefts rights).hit = some (left, right)) :
    left ∈ lefts ∧ right ∈ rights ∧ leftMap left = rightMap right := by
  rw [indexed_search_equivalent encode injective] at found
  exact FiniteCrossSearch.search_sound leftMap rightMap lefts rights left right found

theorem indexed_search_failure_iff (encode : Output → Key) (injective : Function.Injective encode)
    (leftMap rightMap : Input → Output) (lefts rights : List Input) :
    (indexedSearch encode leftMap rightMap lefts rights).hit = none ↔
      ∀ left ∈ lefts, ∀ right ∈ rights, leftMap left ≠ rightMap right := by
  rw [indexed_search_equivalent encode injective]
  exact FiniteCrossSearch.search_failure_iff leftMap rightMap lefts rights

theorem indexed_search_completes (encode : Output → Key) (injective : Function.Injective encode)
    (leftMap rightMap : Input → Output) (lefts rights : List Input)
    (intersection : ∃ left ∈ lefts, ∃ right ∈ rights, leftMap left = rightMap right) :
    ∃ pair, (indexedSearch encode leftMap rightMap lefts rights).hit = some pair := by
  rw [indexed_search_equivalent encode injective]
  exact FiniteCrossSearch.search_completes_on_intersection leftMap rightMap lefts rights intersection

section SameState
variable [DecidableEq Input]

theorem indexed_same_scan_equivalent (encode : Output → Key) (injective : Function.Injective encode)
    (compress : Input → Output) (indexed : Key → Option Input) (table : Output → Option Input)
    (reads : ∀ output, indexed (encode output) = table output) (candidates : List Input) :
    sameScan (fun input => encode (compress input)) indexed candidates = sameScan compress table candidates := by
  induction candidates generalizing indexed table with
  | nil => rfl
  | cons current rest ih =>
      have nextReads : ∀ output,
          overwrite indexed (encode (compress current)) current (encode output) =
            overwrite table (compress current) current output := by
        intro output
        by_cases equal : compress current = output
        · simp [overwrite, equal]
        · have different : encode (compress current) ≠ encode output := fun h => equal (injective h)
          simp [overwrite, equal, different, reads]
      have tailSame := ih (overwrite indexed (encode (compress current)) current)
        (overwrite table (compress current) current) nextReads
      cases observed : table (compress current) with
      | none => simp only [sameScan, reads, observed]; rw [tailSame]
      | some earlier =>
          by_cases equal : earlier = current <;>
            simp [sameScan, reads, observed, equal, tailSame]

theorem empty_indexed_same_equivalent (encode : Output → Key) (injective : Function.Injective encode)
    (compress : Input → Output) (candidates : List Input) (distinct : candidates.Nodup) :
    sameScan (fun input => encode (compress input)) (fun _ => none) candidates =
      FiniteCollisionSearch.scan compress [] candidates := by
  rw [indexed_same_scan_equivalent encode injective compress (fun _ => none) (fun _ => none) (by simp),
    empty_same_scan_equivalent compress candidates distinct]

end SameState

def byteEquivalence : BitVec 8 ≃ Fin 256 where
  toFun value := ⟨value.toNat, value.isLt⟩
  invFun value := BitVec.ofNat 8 value.val
  left_inv value := by
    apply BitVec.eq_of_toNat_eq
    simp
  right_inv value := by
    apply Fin.ext
    simp

local instance byteFintype : Fintype (BitVec 8) :=
  Fintype.ofEquiv (Fin 256) byteEquivalence.symm

theorem byte_output_card : Fintype.card (BitVec 8) = 256 := by
  simpa using Fintype.card_congr byteEquivalence

theorem pair_output_card : Fintype.card (BitVec 8 × BitVec 8) = 65536 := by
  rw [Fintype.card_prod, byte_output_card]

/-- A complete indexed same-state search over actual valid counter blocks. -/
theorem indexed_counter_search_total {Value : Type} [Fintype Value] [DecidableEq Value]
    (encode : Value → Nat) (injective : Function.Injective encode)
    (compress : List CollisionCounterEncoding.Byte → Value)
    (domain : CollisionCounterEncoding.Byte) (fits : Fintype.card Value < 256 ^ 15) :
    ∃ left right,
      (sameScan (fun input => encode (compress input)) (fun _ => none)
        (CollisionCounterEncoding.candidates domain (Fintype.card Value))).collision = some (left, right) ∧
      left ≠ right ∧ compress left = compress right ∧ left.length = 16 ∧ right.length = 16 ∧
      (sameScan (fun input => encode (compress input)) (fun _ => none)
        (CollisionCounterEncoding.candidates domain (Fintype.card Value))).calls ≤ Fintype.card Value + 1 := by
  rw [empty_indexed_same_equivalent encode injective compress _
    (CollisionCounterEncoding.candidates_distinct domain _ fits)]
  exact CollisionCounterEncoding.manual_same_state_total compress domain fits

theorem one_byte_source_search_total
    (compress : List CollisionCounterEncoding.Byte → BitVec 8)
    (domain : CollisionCounterEncoding.Byte) :
    ∃ left right,
      (sameScan (fun input => byteIndex (compress input)) (fun _ => none)
        (CollisionCounterEncoding.candidates domain 256)).collision = some (left, right) ∧
      left ≠ right ∧ compress left = compress right ∧ left.length = 16 ∧ right.length = 16 ∧
      (sameScan (fun input => byteIndex (compress input)) (fun _ => none)
        (CollisionCounterEncoding.candidates domain 256)).calls ≤ 257 := by
  simpa only [byte_output_card] using indexed_counter_search_total byteIndex byte_index_injective
    compress domain (by rw [byte_output_card]; decide +kernel)

theorem two_byte_source_search_total
    (compress : List CollisionCounterEncoding.Byte → BitVec 8 × BitVec 8)
    (domain : CollisionCounterEncoding.Byte) :
    ∃ left right,
      (sameScan (fun input => pairIndex (compress input)) (fun _ => none)
        (CollisionCounterEncoding.candidates domain 65536)).collision = some (left, right) ∧
      left ≠ right ∧ compress left = compress right ∧ left.length = 16 ∧ right.length = 16 ∧
      (sameScan (fun input => pairIndex (compress input)) (fun _ => none)
        (CollisionCounterEncoding.candidates domain 65536)).calls ≤ 65537 := by
  simpa only [pair_output_card] using indexed_counter_search_total pairIndex pair_index_injective
    compress domain (by rw [pair_output_card]; decide +kernel)

theorem indexed_bridge_failure_iff (encode : Output → Key) (injective : Function.Injective encode)
    (compress : Input → Output) (targets : List Output) (candidates : List Input) :
    (crossScan compress
      (fun output => buildCache (fun _ => none)
        (targets.map fun target => (target, encode target)) (encode output)) candidates).hit = none ↔
      ∀ candidate ∈ candidates, compress candidate ∉ targets := by
  have same := cross_scan_equivalent compress
    (fun output => buildCache (fun _ => none)
      (targets.map fun target => (target, encode target)) (encode output))
    (targets.map fun target => (target, target)) candidates (by
      intro output
      have equal := indexed_cache_equivalent encode injective
        (targets.map fun target => (target, target)) output
      simpa only [List.map_map, Function.comp_def] using equal)
  rw [same]
  exact FiniteCrossSearch.bridge_failure_iff compress targets candidates

structure NativeReport (Input Output : Type) where
  hit : Option (Input × Input × Output)
  calls : Nat
deriving Repr

def project (report : NativeReport Input Output) : FiniteCollisionSearch.Report Input :=
  ⟨report.hit.map (fun triple => (triple.1, triple.2.1)), report.calls⟩

section Native
variable [DecidableEq Input]

/-- Return the already-computed common output along with the colliding inputs.
The controller can advance its chaining state without recompressing either block. -/
def nativeSameScan (compress : Input → Output) (encode : Output → Key)
    (table : Key → Option Input) : List Input → NativeReport Input Output
  | [] => ⟨none, 0⟩
  | current :: rest =>
      let output := compress current
      let key := encode output
      let following := nativeSameScan compress encode (overwrite table key current) rest
      match table key with
      | none => ⟨following.hit, following.calls + 1⟩
      | some earlier =>
          if earlier = current then ⟨following.hit, following.calls + 1⟩
          else ⟨some (earlier, current, output), 1⟩

omit [DecidableEq Output] in
theorem native_same_scan_projection (compress : Input → Output) (encode : Output → Key)
    (table : Key → Option Input) (candidates : List Input) :
    project (nativeSameScan compress encode table candidates) =
      sameScan (fun input => encode (compress input)) table candidates := by
  induction candidates generalizing table with
  | nil => rfl
  | cons current rest ih =>
      have tailSame := ih (overwrite table (encode (compress current)) current)
      cases observed : table (encode (compress current)) with
      | none =>
          simp only [nativeSameScan, observed, project, sameScan]
          have hit := congrArg FiniteCollisionSearch.Report.collision tailSame
          have count := congrArg FiniteCollisionSearch.Report.calls tailSame
          change _ = _ at hit count
          rw [← hit, ← count]
          rfl
      | some earlier =>
          by_cases equal : earlier = current
          · simp only [nativeSameScan, observed, ite_eq_left equal, project, sameScan]
            have hit := congrArg FiniteCollisionSearch.Report.collision tailSame
            have count := congrArg FiniteCollisionSearch.Report.calls tailSame
            change _ = _ at hit count
            rw [← hit, ← count]
            rfl
          · simp [nativeSameScan, observed, equal, project, sameScan]

omit [DecidableEq Output] in
theorem native_hit_output (compress : Input → Output) (encode : Output → Key)
    (table : Key → Option Input) (candidates : List Input) (left right : Input) (output : Output)
    (found : (nativeSameScan compress encode table candidates).hit = some (left, right, output)) :
    compress right = output := by
  induction candidates generalizing table with
  | nil => simp [nativeSameScan] at found
  | cons current rest ih =>
      cases observed : table (encode (compress current)) with
      | none =>
          apply ih (overwrite table (encode (compress current)) current)
          simpa [nativeSameScan, observed] using found
      | some earlier =>
          by_cases equal : earlier = current
          · apply ih (overwrite table (encode (compress current)) current)
            simpa [nativeSameScan, observed, equal] using found
          · simp only [nativeSameScan, observed, ite_eq_right equal, Option.some.injEq,
              Prod.mk.injEq] at found
            rcases found with ⟨_, rightEqual, outputEqual⟩
            simpa only [rightEqual] using outputEqual

end Native

theorem native_counter_step_total {Value : Type} [Fintype Value] [DecidableEq Value]
    (encode : Value → Nat) (injective : Function.Injective encode)
    (compress : List CollisionCounterEncoding.Byte → Value)
    (domain : CollisionCounterEncoding.Byte) (fits : Fintype.card Value < 256 ^ 15) :
    ∃ left right output,
      (nativeSameScan compress encode (fun _ => none)
        (CollisionCounterEncoding.candidates domain (Fintype.card Value))).hit = some (left, right, output) ∧
      left ≠ right ∧ compress left = output ∧ compress right = output ∧
      left.length = 16 ∧ right.length = 16 ∧
      (nativeSameScan compress encode (fun _ => none)
        (CollisionCounterEncoding.candidates domain (Fintype.card Value))).calls ≤ Fintype.card Value + 1 := by
  obtain ⟨left, right, found, different, equal, leftWidth, rightWidth, bound⟩ :=
    indexed_counter_search_total encode injective compress domain fits
  have projection := native_same_scan_projection compress encode (fun _ => none)
    (CollisionCounterEncoding.candidates domain (Fintype.card Value))
  have pairFound := congrArg FiniteCollisionSearch.Report.collision projection
  rw [found] at pairFound
  cases nativeFound : (nativeSameScan compress encode (fun _ => none)
      (CollisionCounterEncoding.candidates domain (Fintype.card Value))).hit with
  | none => simp [project, nativeFound] at pairFound
  | some triple =>
      rcases triple with ⟨first, second, output⟩
      simp only [project, nativeFound, Option.map_some, Option.some.injEq, Prod.mk.injEq] at pairFound
      rcases pairFound with ⟨rfl, rfl⟩
      have outputExact := native_hit_output compress encode (fun _ => none)
        (CollisionCounterEncoding.candidates domain (Fintype.card Value)) first second output nativeFound
      have calls := congrArg FiniteCollisionSearch.Report.calls projection
      refine ⟨first, second, output, rfl, different, equal.trans outputExact, outputExact,
        leftWidth, rightWidth, ?_⟩
      change (nativeSameScan compress encode (fun _ => none)
        (CollisionCounterEncoding.candidates domain (Fintype.card Value))).calls = _ at calls
      rw [calls]
      exact bound

end Cryptopals.CollisionSourceSearch
