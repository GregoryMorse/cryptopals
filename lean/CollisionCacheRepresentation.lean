import FiniteCrossSearch
import FiniteCollisionSearch

set_option autoImplicit false
set_option Elab.async false

namespace Cryptopals.CollisionCacheRepresentation

variable {Input Output Key : Type} [DecidableEq Output]

def keepFirst (table : Output → Option Input) (entry : Input × Output) : Output → Option Input :=
  fun key => if entry.2 = key then (table key).orElse (fun _ => some entry.1) else table key

def buildCache (table : Output → Option Input) (entries : List (Input × Output)) :
    Output → Option Input := entries.foldl keepFirst table

theorem occupied_entry_retained (table : Output → Option Input) (entry : Input × Output)
    (key : Output) (value : Input) (occupied : table key = some value) :
    keepFirst table entry key = some value := by
  by_cases same : entry.2 = key <;> simp [keepFirst, same, occupied]

theorem built_cache_lookup (table : Output → Option Input) (entries : List (Input × Output))
    (key : Output) :
    buildCache table entries key = (table key).orElse (fun _ => FiniteCrossSearch.lookup key entries) := by
  induction entries generalizing table with
  | nil => simp [buildCache, FiniteCrossSearch.lookup]
  | cons entry rest ih =>
      change buildCache (keepFirst table entry) rest key = _
      rw [ih]
      rcases entry with ⟨value, saved⟩
      by_cases same : saved = key <;>
        cases current : table key <;> simp [keepFirst, FiniteCrossSearch.lookup, same, current]

theorem empty_built_cache_lookup (entries : List (Input × Output)) (key : Output) :
    buildCache (fun _ => none) entries key = FiniteCrossSearch.lookup key entries := by
  simp [built_cache_lookup]

theorem indexed_lookup_equivalent [DecidableEq Key] (encode : Output → Key)
    (injective : Function.Injective encode) (entries : List (Input × Output)) (key : Output) :
    FiniteCrossSearch.lookup (encode key) (entries.map fun entry => (entry.1, encode entry.2)) =
      FiniteCrossSearch.lookup key entries := by
  induction entries with
  | nil => rfl
  | cons entry rest ih =>
      rcases entry with ⟨value, saved⟩
      have equivalent : encode saved = encode key ↔ saved = key :=
        ⟨fun equal => injective equal, fun equal => congrArg encode equal⟩
      simp [FiniteCrossSearch.lookup, equivalent, ih]

theorem indexed_cache_equivalent [DecidableEq Key] (encode : Output → Key)
    (injective : Function.Injective encode) (entries : List (Input × Output)) (key : Output) :
    buildCache (fun _ => none) (entries.map fun entry => (entry.1, encode entry.2)) (encode key) =
      FiniteCrossSearch.lookup key entries := by
  rw [empty_built_cache_lookup, indexed_lookup_equivalent encode injective]

def byteIndex (value : BitVec 8) : Nat := value.toNat

def pairIndex (value : BitVec 8 × BitVec 8) : Nat := 256 * value.1.toNat + value.2.toNat

theorem byte_index_range (value : BitVec 8) : byteIndex value < 256 := value.isLt

theorem byte_index_injective : Function.Injective byteIndex := by
  intro left right equal
  exact BitVec.eq_of_toNat_eq equal

theorem pair_index_range (value : BitVec 8 × BitVec 8) : pairIndex value < 65536 := by
  have first := byte_index_range value.1
  have second := byte_index_range value.2
  unfold byteIndex at first second
  unfold pairIndex
  omega

theorem pair_index_injective : Function.Injective pairIndex := by
  intro left right equal
  have leftLow := byte_index_range left.2
  have rightLow := byte_index_range right.2
  unfold byteIndex at leftLow rightLow
  unfold pairIndex at equal
  have high : left.1.toNat = right.1.toNat := by omega
  have low : left.2.toNat = right.2.toNat := by omega
  exact Prod.ext (BitVec.eq_of_toNat_eq high) (BitVec.eq_of_toNat_eq low)

section SameState
variable [DecidableEq Input]

theorem history_match_eq_lookup (current : Input) (output : Output)
    (seen : List (Input × Output)) (fresh : ∀ entry ∈ seen, entry.1 ≠ current) :
    FiniteCollisionSearch.priorMatch current output seen = FiniteCrossSearch.lookup output seen := by
  induction seen with
  | nil => rfl
  | cons entry rest ih =>
      rcases entry with ⟨earlier, saved⟩
      have different := fresh (earlier, saved) (by simp)
      have tail := ih (fun value member => fresh value (List.mem_cons_of_mem _ member))
      simp [FiniteCollisionSearch.priorMatch, FiniteCrossSearch.lookup, different, tail]

def overwrite (table : Output → Option Input) (key : Output) (value : Input) :
    Output → Option Input := fun queried => if key = queried then some value else table queried

omit [DecidableEq Input] in
theorem overwritten_lookup (table : Output → Option Input) (seen : List (Input × Output))
    (reads : ∀ key, table key = FiniteCrossSearch.lookup key seen)
    (value : Input) (output key : Output) :
    overwrite table output value key = FiniteCrossSearch.lookup key ((value, output) :: seen) := by
  simp [overwrite, FiniteCrossSearch.lookup, reads]

def sameScan (compress : Input → Output) (table : Output → Option Input) :
    List Input → FiniteCollisionSearch.Report Input
  | [] => ⟨none, 0⟩
  | current :: rest =>
      let output := compress current
      let following := sameScan compress (overwrite table output current) rest
      match table output with
      | none => ⟨following.collision, following.calls + 1⟩
      | some earlier =>
          if earlier = current then ⟨following.collision, following.calls + 1⟩
          else ⟨some (earlier, current), 1⟩

theorem same_scan_equivalent (compress : Input → Output) (table : Output → Option Input)
    (seen : List (Input × Output)) (candidates : List Input)
    (reads : ∀ key, table key = FiniteCrossSearch.lookup key seen)
    (fresh : ∀ entry ∈ seen, ∀ current ∈ candidates, entry.1 ≠ current)
    (distinct : candidates.Nodup) :
    sameScan compress table candidates = FiniteCollisionSearch.scan compress seen candidates := by
  induction candidates generalizing table seen with
  | nil => rfl
  | cons current rest ih =>
      have headFresh : ∀ entry ∈ seen, entry.1 ≠ current :=
        fun entry member => fresh entry member current (by simp)
      have tailDistinct := (List.nodup_cons.mp distinct).2
      have nextFresh : ∀ entry ∈ (current, compress current) :: seen,
          ∀ value ∈ rest, entry.1 ≠ value := by
        intro entry member value later
        rcases List.mem_cons.mp member with rfl | previous
        · intro equal
          change current = value at equal
          apply (List.nodup_cons.mp distinct).1
          rw [equal]
          exact later
        · exact fresh entry previous value (List.mem_cons_of_mem _ later)
      have tailSame := ih (overwrite table (compress current) current)
        ((current, compress current) :: seen)
        (fun key => overwritten_lookup table seen reads current (compress current) key)
        nextFresh tailDistinct
      have historySame := history_match_eq_lookup current (compress current) seen headFresh
      cases matched : FiniteCrossSearch.lookup (compress current) seen with
      | none =>
          simp only [sameScan, reads, matched, FiniteCollisionSearch.scan, historySame]
          rw [tailSame]
      | some earlier =>
          have different := headFresh (earlier, compress current)
            (FiniteCrossSearch.lookup_sound _ _ _ matched)
          simp [sameScan, reads, matched, different, FiniteCollisionSearch.scan, historySame]

theorem empty_same_scan_equivalent (compress : Input → Output) (candidates : List Input)
    (distinct : candidates.Nodup) :
    sameScan compress (fun _ => none) candidates = FiniteCollisionSearch.scan compress [] candidates :=
  same_scan_equivalent compress (fun _ => none) [] candidates (by simp [FiniteCrossSearch.lookup])
    (by simp) distinct

end SameState

def crossScan (compress : Input → Output) (table : Output → Option Key) :
    List Input → FiniteCrossSearch.Report Key Input
  | [] => ⟨none, 0⟩
  | current :: rest =>
      match table (compress current) with
      | some earlier => ⟨some (earlier, current), 1⟩
      | none =>
          let following := crossScan compress table rest
          ⟨following.hit, following.calls + 1⟩

theorem cross_scan_equivalent (compress : Input → Output) (table : Output → Option Key)
    (entries : List (Key × Output)) (candidates : List Input)
    (reads : ∀ key, table key = FiniteCrossSearch.lookup key entries) :
    crossScan compress table candidates = FiniteCrossSearch.scan compress entries candidates := by
  induction candidates with
  | nil => rfl
  | cons current rest ih =>
      cases matched : FiniteCrossSearch.lookup (compress current) entries with
      | none => simp only [crossScan, reads, matched, FiniteCrossSearch.scan]; rw [ih]
      | some earlier => simp [crossScan, reads, matched, FiniteCrossSearch.scan]

theorem built_cross_scan_equivalent (compress : Input → Output)
    (entries : List (Key × Output)) (candidates : List Input) :
    crossScan compress (buildCache (fun _ => none) entries) candidates =
      FiniteCrossSearch.scan compress entries candidates :=
  cross_scan_equivalent compress _ entries candidates (empty_built_cache_lookup entries)

end Cryptopals.CollisionCacheRepresentation
