import Fault66ProbeCapacity
import IncrementalBabyTable
import Mathlib.Tactic

set_option autoImplicit false

/-! A functional-slot model of the Python/C# manual baby tables. The key hash
is arbitrary: collisions are allowed. The bounded insertion scan is modeled
below; literal source-level mutable-array representation remains separate. -/
namespace Cryptopals.Fault66ProbeMap

variable {K : Type*} [DecidableEq K] (capacity : ℕ) [NeZero capacity]

abbrev Slots (K : Type*) (capacity : ℕ) :=
  ZMod capacity → Option (K × ℕ)

def place (slots : Slots K capacity) (position : ZMod capacity)
    (key : K) (index : ℕ) : Slots K capacity :=
  fun slot => if slot = position then some (key, index) else slots slot

def scan (slots : Slots K capacity) (hash : K → ZMod capacity)
    (key : K) : ℕ → ℕ → Option ℕ
  | 0, _ => none
  | fuel + 1, offset =>
      match slots (hash key + offset) with
      | none => none
      | some (stored, index) =>
          if stored = key then some index
          else scan slots hash key fuel (offset + 1)

def lookup (slots : Slots K capacity) (hash : K → ZMod capacity)
    (key : K) : Option ℕ :=
  scan capacity slots hash key capacity 0

/-- The hosts' bounded insertion probe returns the stored index on a duplicate
or the first vacant probe offset for a new key. -/
def insertSearch (slots : Slots K capacity)
    (hash : K → ZMod capacity) (key : K) :
    ℕ → ℕ → Option (ℕ ⊕ ℕ)
  | 0, _ => none
  | fuel + 1, offset =>
      match slots (hash key + offset) with
      | none => some (.inr offset)
      | some (stored, index) =>
          if stored = key then some (.inl index)
          else insertSearch slots hash key fuel (offset + 1)

def sourceInsert (slots : Slots K capacity)
    (hash : K → ZMod capacity) (key : K) (index : ℕ) :
    Slots K capacity :=
  match insertSearch capacity slots hash key capacity 0 with
  | some (.inr offset) =>
      place capacity slots (hash key + offset) key index
  | _ => slots

omit [NeZero capacity] in
theorem scan_sound (slots : Slots K capacity)
    (hash : K → ZMod capacity) (key : K)
    (fuel offset result : ℕ)
    (found : scan capacity slots hash key fuel offset = some result) :
    ∃ step < fuel,
      slots (hash key + (offset + step)) = some (key, result) := by
  induction fuel generalizing offset with
  | zero => simp [scan] at found
  | succ remaining ih =>
      cases current : slots (hash key + offset) with
      | none => simp [scan, current] at found
      | some entry =>
          obtain ⟨stored, index⟩ := entry
          by_cases same : stored = key
          · have resultEq : index = result := by
              simpa [scan, current, same] using found
            subst stored
            subst index
            exact ⟨0, by omega, by simpa using current⟩
          · have later :
                scan capacity slots hash key remaining (offset + 1) =
                  some result := by
              simpa [scan, current, same] using found
            obtain ⟨step, within, hit⟩ := ih (offset + 1) later
            refine ⟨step + 1, by omega, ?_⟩
            simpa [Nat.cast_add, add_assoc, add_comm, add_left_comm] using hit

omit [NeZero capacity] in
theorem lookup_sound (slots : Slots K capacity)
    (hash : K → ZMod capacity) (key : K) (result : ℕ)
    (found : lookup capacity slots hash key = some result) :
    ∃ step < capacity,
      slots (hash key + step) = some (key, result) := by
  simpa [lookup] using scan_sound capacity slots hash key capacity 0 result found

omit [NeZero capacity] in
theorem insert_search_of_lookup (slots : Slots K capacity)
    (hash : K → ZMod capacity) (key : K)
    (fuel offset index : ℕ)
    (found : scan capacity slots hash key fuel offset = some index) :
    insertSearch capacity slots hash key fuel offset = some (.inl index) := by
  induction fuel generalizing offset with
  | zero => simp [scan] at found
  | succ remaining ih =>
      cases current : slots (hash key + offset) with
      | none => simp [scan, current] at found
      | some entry =>
          obtain ⟨stored, previous⟩ := entry
          by_cases same : stored = key
          · have equal : previous = index := by
              simpa [scan, current, same] using found
            subst previous
            simp [insertSearch, current, same]
          · have later : scan capacity slots hash key remaining
                (offset + 1) = some index := by
              simpa [scan, current, same] using found
            simpa [insertSearch, current, same] using ih (offset + 1) later

omit [NeZero capacity] in
theorem insert_search_of_first_empty (slots : Slots K capacity)
    (hash : K → ZMod capacity) (key : K)
    (fuel offset step : ℕ) (within : step < fuel)
    (empty : slots (hash key + (offset + step)) = none)
    (earlier : ∀ j < step, ∃ stored index,
      slots (hash key + (offset + j)) = some (stored, index) ∧
        stored ≠ key) :
    insertSearch capacity slots hash key fuel offset =
      some (.inr (offset + step)) := by
  induction step generalizing fuel offset with
  | zero =>
      cases fuel with
      | zero => omega
      | succ remaining =>
          have emptyStart : slots (hash key + offset) = none := by
            simpa using empty
          simp [insertSearch, emptyStart]
  | succ step ih =>
      cases fuel with
      | zero => omega
      | succ remaining =>
          obtain ⟨stored, previous, current, different⟩ :=
            earlier 0 (by omega)
          have currentStart : slots (hash key + offset) =
              some (stored, previous) := by simpa using current
          have laterEmpty :
              slots (hash key + ((offset + 1) + step)) = none := by
            simpa [Nat.cast_add, add_assoc, add_comm, add_left_comm]
              using empty
          have laterEarlier : ∀ j < step, ∃ other value,
              slots (hash key + ((offset + 1) + j)) =
                some (other, value) ∧ other ≠ key := by
            intro j jWithin
            obtain ⟨other, value, atOther, distinct⟩ :=
              earlier (j + 1) (by omega)
            exact ⟨other, value,
              by simpa [Nat.cast_add, add_assoc, add_comm, add_left_comm]
                using atOther, distinct⟩
          have later := ih remaining (offset + 1) (by omega)
            (by simpa only [Nat.cast_add, Nat.cast_one] using laterEmpty)
            (by simpa only [Nat.cast_add, Nat.cast_one] using laterEarlier)
          simpa [insertSearch, currentStart, different, Nat.add_assoc,
            Nat.add_comm, Nat.add_left_comm]
            using later

omit [NeZero capacity] in
theorem scan_complete (slots : Slots K capacity)
    (hash : K → ZMod capacity) (key : K)
    (fuel offset step result : ℕ) (within : step < fuel)
    (hit : slots (hash key + (offset + step)) = some (key, result))
    (earlier : ∀ j < step, ∃ stored index,
      slots (hash key + (offset + j)) = some (stored, index) ∧
        stored ≠ key) :
    scan capacity slots hash key fuel offset = some result := by
  induction step generalizing fuel offset with
  | zero =>
      cases fuel with
      | zero => omega
      | succ remaining =>
          have hitStart : slots (hash key + offset) =
              some (key, result) := by simpa using hit
          simp [scan, hitStart]
  | succ step ih =>
      cases fuel with
      | zero => omega
      | succ remaining =>
          obtain ⟨stored, index, current, different⟩ :=
            earlier 0 (by omega)
          have currentAtStart :
              slots (hash key + offset) = some (stored, index) := by
            simpa using current
          have laterHit :
              slots (hash key + ((offset + 1) + step)) =
                some (key, result) := by
            simpa [Nat.cast_add, add_assoc, add_comm, add_left_comm] using hit
          have laterEarlier : ∀ j < step, ∃ other value,
              slots (hash key + ((offset + 1) + j)) =
                some (other, value) ∧ other ≠ key := by
            intro j jWithin
            obtain ⟨other, value, atOther, notKey⟩ :=
              earlier (j + 1) (by omega)
            exact ⟨other, value,
              by simpa [Nat.cast_add, add_assoc, add_comm, add_left_comm]
                using atOther, notKey⟩
          have later := ih remaining (offset + 1) (by omega)
            (by simpa only [Nat.cast_add, Nat.cast_one] using laterHit)
            (by simpa only [Nat.cast_add, Nat.cast_one] using laterEarlier)
          simpa [scan, currentAtStart, different] using later

omit [NeZero capacity] in
theorem scan_some_preserved (slots : Slots K capacity)
    (hash : K → ZMod capacity) (query newKey : K)
    (position : ZMod capacity) (newIndex fuel offset result : ℕ)
    (empty : slots position = none)
    (found : scan capacity slots hash query fuel offset = some result) :
    scan capacity (place capacity slots position newKey newIndex)
      hash query fuel offset = some result := by
  induction fuel generalizing offset with
  | zero => simp [scan] at found
  | succ remaining ih =>
      cases current : slots (hash query + offset) with
      | none => simp [scan, current] at found
      | some entry =>
          obtain ⟨stored, index⟩ := entry
          have differentSlot : hash query + offset ≠ position := by
            intro sameSlot
            rw [sameSlot, empty] at current
            contradiction
          have newCurrent :
              place capacity slots position newKey newIndex
                (hash query + offset) = some (stored, index) := by
            simp [place, differentSlot, current]
          by_cases sameKey : stored = query
          · have resultEq : index = result := by
              simpa [scan, current, sameKey] using found
            subst index
            simp [scan, newCurrent, sameKey]
          · have later :
                scan capacity slots hash query remaining (offset + 1) =
                  some result := by
              simpa [scan, current, sameKey] using found
            have retained := ih (offset + 1) later
            simpa [scan, newCurrent, sameKey] using retained

omit [NeZero capacity] in
theorem lookup_some_preserved (slots : Slots K capacity)
    (hash : K → ZMod capacity) (query newKey : K)
    (position : ZMod capacity) (newIndex result : ℕ)
    (empty : slots position = none)
    (found : lookup capacity slots hash query = some result) :
    lookup capacity (place capacity slots position newKey newIndex)
      hash query = some result := by
  exact scan_some_preserved capacity slots hash query newKey position
    newIndex capacity 0 result empty found

omit [NeZero capacity] in
theorem earlier_probe_ne (start : ZMod capacity) (earlier later : ℕ)
    (ordered : earlier < later) (within : later < capacity) :
    start + earlier ≠ start + later := by
  intro equal
  have both : (⟨earlier, by omega⟩ : Fin capacity) =
      ⟨later, within⟩ :=
    Fault66ProbeCapacity.probe_distinct capacity start
      ⟨earlier, by omega⟩ ⟨later, within⟩ equal
  have same : earlier = later := by
    simpa using congrArg Fin.val both
  omega

omit [NeZero capacity] in
theorem placed_lookup_new (slots : Slots K capacity)
    (hash : K → ZMod capacity) (key : K)
    (step index : ℕ) (within : step < capacity)
    (earlier : ∀ j < step, ∃ stored value,
      slots (hash key + j) = some (stored, value) ∧ stored ≠ key) :
    lookup capacity
      (place capacity slots (hash key + step) key index)
      hash key = some index := by
  unfold lookup
  apply scan_complete capacity _ hash key capacity 0 step index within
  · simp [place]
  · intro j jWithin
    obtain ⟨stored, value, atSlot, distinctKey⟩ := earlier j jWithin
    refine ⟨stored, value, ?_, distinctKey⟩
    have distinctSlot := earlier_probe_ne capacity (hash key) j step
      jWithin within
    simpa [place, distinctSlot] using atSlot

/-- Every stored entry is reachable from its own hash before an empty slot. -/
def WellFormed (slots : Slots K capacity)
    (hash : K → ZMod capacity) : Prop :=
  ∀ position key index, slots position = some (key, index) →
    lookup capacity slots hash key = some index

omit [NeZero capacity] in
theorem placed_well_formed (slots : Slots K capacity)
    (hash : K → ZMod capacity) (key : K) (step index : ℕ)
    (within : step < capacity)
    (empty : slots (hash key + step) = none)
    (earlier : ∀ j < step, ∃ stored value,
      slots (hash key + j) = some (stored, value) ∧ stored ≠ key)
    (valid : WellFormed capacity slots hash) :
    WellFormed capacity
      (place capacity slots (hash key + step) key index) hash := by
  intro position query result atPosition
  by_cases inserted : position = hash key + step
  · have pairEqual : (key, index) = (query, result) := by
      simpa [place, inserted] using atPosition
    have keyEqual : query = key :=
      (congrArg Prod.fst pairEqual).symm
    have indexEqual : result = index :=
      (congrArg Prod.snd pairEqual).symm
    subst query
    subst result
    exact placed_lookup_new capacity slots hash key step index within earlier
  · have oldPosition : slots position = some (query, result) := by
      simpa [place, inserted] using atPosition
    exact lookup_some_preserved capacity slots hash query key
      (hash key + step) index result empty
      (valid position query result oldPosition)

omit [NeZero capacity] in
theorem placed_lookup_eq_first_insert (slots : Slots K capacity)
    (hash : K → ZMod capacity) (key query : K)
    (step index : ℕ) (within : step < capacity)
    (empty : slots (hash key + step) = none)
    (earlier : ∀ j < step, ∃ stored value,
      slots (hash key + j) = some (stored, value) ∧ stored ≠ key)
    (valid : WellFormed capacity slots hash)
    (absent : lookup capacity slots hash key = none) :
    lookup capacity
      (place capacity slots (hash key + step) key index)
      hash query =
      (lookup capacity slots hash query).or
        (if key = query then some index else none) := by
  by_cases same : query = key
  · subst query
    simp [absent, placed_lookup_new capacity slots hash key step index
      within earlier]
  · cases previous : lookup capacity slots hash query with
    | some oldIndex =>
        have retained := lookup_some_preserved capacity slots hash query key
          (hash key + step) index oldIndex empty previous
        simpa [previous, same] using retained
    | none =>
        have stillAbsent : lookup capacity
            (place capacity slots (hash key + step) key index)
            hash query = none := by
          cases found : lookup capacity
              (place capacity slots (hash key + step) key index)
              hash query with
          | none => rfl
          | some result =>
              obtain ⟨offset, _, atSlot⟩ := lookup_sound capacity
                (place capacity slots (hash key + step) key index)
                hash query result found
              by_cases atNew : hash query + offset = hash key + step
              · have pairEqual : (key, index) = (query, result) := by
                  simpa [place, atNew] using atSlot
                exact False.elim (same (congrArg Prod.fst pairEqual).symm)
              · have oldSlot : slots (hash query + offset) =
                    some (query, result) := by
                  simpa [place, atNew] using atSlot
                have oldFound := valid (hash query + offset) query result oldSlot
                rw [previous] at oldFound
                contradiction
        simpa [previous, Ne.symm same] using stillAbsent

omit [NeZero capacity] in
theorem empty_well_formed (hash : K → ZMod capacity) :
    WellFormed capacity (fun _ => none) hash := by
  intro position key index atPosition
  simp at atPosition

theorem empty_lookup (hash : K → ZMod capacity) (key : K) :
    lookup capacity (fun _ => none) hash key = none := by
  unfold lookup
  cases capacity with
  | zero => simp [scan]
  | succ remaining => simp [scan]

omit [NeZero capacity] in
theorem placed_refines_incremental_table (slots : Slots K capacity)
    (hash : K → ZMod capacity) (entries : K → Option ℕ)
    (key : K) (step index : ℕ) (within : step < capacity)
    (empty : slots (hash key + step) = none)
    (earlier : ∀ j < step, ∃ stored value,
      slots (hash key + j) = some (stored, value) ∧ stored ≠ key)
    (valid : WellFormed capacity slots hash)
    (represents : ∀ query,
      lookup capacity slots hash query = entries query)
    (absent : entries key = none) :
    WellFormed capacity
      (place capacity slots (hash key + step) key index) hash ∧
    ∀ query, lookup capacity
      (place capacity slots (hash key + step) key index)
      hash query =
      Cryptopals.IncrementalBabyTable.insertFirst entries key index query := by
  constructor
  · exact placed_well_formed capacity slots hash key step index within
      empty earlier valid
  · intro query
    have missing : lookup capacity slots hash key = none := by
      rw [represents key, absent]
    calc
      lookup capacity
          (place capacity slots (hash key + step) key index)
          hash query =
          (lookup capacity slots hash query).or
            (if key = query then some index else none) :=
        placed_lookup_eq_first_insert capacity slots hash key query step index
          within empty earlier valid missing
      _ = (entries query).or
            (if key = query then some index else none) := by
        rw [represents query]
      _ = Cryptopals.IncrementalBabyTable.insertFirst
            entries key index query := rfl

omit [NeZero capacity] in
theorem duplicate_refines_incremental_table (slots : Slots K capacity)
    (hash : K → ZMod capacity) (entries : K → Option ℕ)
    (key : K) (index earlierIndex : ℕ)
    (represents : ∀ query,
      lookup capacity slots hash query = entries query)
    (already : entries key = some earlierIndex) :
    ∀ query, lookup capacity slots hash query =
      Cryptopals.IncrementalBabyTable.insertFirst entries key index query := by
  intro query
  rw [represents query]
  by_cases same : key = query
  · subst query
    simp [Cryptopals.IncrementalBabyTable.insertFirst, already]
  · simp [Cryptopals.IncrementalBabyTable.insertFirst, same]

def occupied (slots : Slots K capacity) : Finset (ZMod capacity) :=
  Finset.univ.filter (fun position => (slots position).isSome)

theorem first_empty_witness (slots : Slots K capacity)
    (hash : K → ZMod capacity) (key : K)
    (valid : WellFormed capacity slots hash)
    (absent : lookup capacity slots hash key = none)
    (room : (occupied capacity slots).card < capacity) :
    ∃ step < capacity,
      slots (hash key + step) = none ∧
      ∀ j < step, ∃ stored value,
        slots (hash key + j) = some (stored, value) ∧ stored ≠ key := by
  obtain ⟨offset, notOccupied⟩ :=
    Fault66ProbeCapacity.probe_finds_empty capacity (hash key)
      (occupied capacity slots) room
  have emptyAt : slots (hash key + offset.val) = none := by
    cases atSlot : slots (hash key + offset.val) with
    | none => rfl
    | some entry =>
        have member :
            hash key + offset.val ∈ occupied capacity slots := by
          simp [occupied, atSlot]
        exact False.elim (notOccupied (by simpa [Fault66ProbeCapacity.probe]
          using member))
  have existsEmpty : ∃ step : ℕ, step < capacity ∧
      slots (hash key + step) = none :=
    ⟨offset.val, offset.isLt, emptyAt⟩
  let step := Nat.find existsEmpty
  obtain ⟨within, atEmpty⟩ := Nat.find_spec existsEmpty
  refine ⟨step, within, atEmpty, ?_⟩
  intro j before
  have occupiedBefore : slots (hash key + j) ≠ none := by
    intro emptyBefore
    exact Nat.find_min existsEmpty before ⟨by omega, emptyBefore⟩
  cases atSlot : slots (hash key + j) with
  | none => exact False.elim (occupiedBefore atSlot)
  | some entry =>
      obtain ⟨stored, value⟩ := entry
      refine ⟨stored, value, rfl, ?_⟩
      intro same
      subst stored
      have found := valid (hash key + j) key value atSlot
      rw [absent] at found
      contradiction

omit [DecidableEq K] in
theorem occupied_place (slots : Slots K capacity)
    (position : ZMod capacity) (key : K) (index : ℕ) :
    occupied capacity (place capacity slots position key index) =
      insert position (occupied capacity slots) := by
  ext slot
  simp only [occupied, Finset.mem_insert, Finset.mem_filter,
    Finset.mem_univ, true_and]
  by_cases same : slot = position
  · subst slot
    simp [place]
  · simp [place, same]

omit [DecidableEq K] in
theorem occupied_place_card_le (slots : Slots K capacity)
    (position : ZMod capacity) (key : K) (index : ℕ) :
    (occupied capacity (place capacity slots position key index)).card ≤
      (occupied capacity slots).card + 1 := by
  rw [occupied_place]
  exact Finset.card_insert_le _ _

theorem insert_step_exists (slots : Slots K capacity)
    (hash : K → ZMod capacity) (entries : K → Option ℕ)
    (key : K) (index : ℕ)
    (valid : WellFormed capacity slots hash)
    (represents : ∀ query,
      lookup capacity slots hash query = entries query)
    (room : (occupied capacity slots).card < capacity) :
    ∃ next : Slots K capacity,
      WellFormed capacity next hash ∧
      (∀ query, lookup capacity next hash query =
        Cryptopals.IncrementalBabyTable.insertFirst entries key index query) ∧
      (occupied capacity next).card ≤
        (occupied capacity slots).card + 1 := by
  cases present : entries key with
  | some oldIndex =>
      refine ⟨slots, valid, ?_, by omega⟩
      exact duplicate_refines_incremental_table capacity slots hash entries
        key index oldIndex represents present
  | none =>
      have absent : lookup capacity slots hash key = none := by
        rw [represents key, present]
      obtain ⟨step, within, empty, earlier⟩ :=
        first_empty_witness capacity slots hash key valid absent room
      let next := place capacity slots (hash key + step) key index
      obtain ⟨nextValid, nextRepresents⟩ :=
        placed_refines_incremental_table capacity slots hash entries
          key step index within empty earlier valid represents present
      exact ⟨next, nextValid, nextRepresents,
        occupied_place_card_le capacity slots (hash key + step) key index⟩

theorem source_insert_refines (slots : Slots K capacity)
    (hash : K → ZMod capacity) (entries : K → Option ℕ)
    (key : K) (index : ℕ)
    (valid : WellFormed capacity slots hash)
    (represents : ∀ query,
      lookup capacity slots hash query = entries query)
    (room : (occupied capacity slots).card < capacity) :
    WellFormed capacity (sourceInsert capacity slots hash key index) hash ∧
    (∀ query, lookup capacity (sourceInsert capacity slots hash key index)
      hash query =
        Cryptopals.IncrementalBabyTable.insertFirst entries key index query) ∧
    (occupied capacity (sourceInsert capacity slots hash key index)).card ≤
      (occupied capacity slots).card + 1 := by
  cases present : entries key with
  | some oldIndex =>
      have found : lookup capacity slots hash key = some oldIndex := by
        rw [represents key, present]
      have search := insert_search_of_lookup capacity slots hash key
        capacity 0 oldIndex found
      simpa [sourceInsert, search] using
        (show WellFormed capacity slots hash ∧
          (∀ query, lookup capacity slots hash query =
            Cryptopals.IncrementalBabyTable.insertFirst
              entries key index query) ∧
          (occupied capacity slots).card ≤
            (occupied capacity slots).card + 1 from
          ⟨valid,
            duplicate_refines_incremental_table capacity slots hash entries
              key index oldIndex represents present,
            by omega⟩)
  | none =>
      have absent : lookup capacity slots hash key = none := by
        rw [represents key, present]
      obtain ⟨step, within, empty, earlier⟩ :=
        first_empty_witness capacity slots hash key valid absent room
      have search : insertSearch capacity slots hash key capacity 0 =
          some (.inr step) := by
        have result := insert_search_of_first_empty capacity slots hash key
          capacity 0 step within
          (by simpa using empty)
          (by intro j jWithin; simpa using earlier j jWithin)
        simpa using result
      obtain ⟨nextValid, nextRepresents⟩ :=
        placed_refines_incremental_table capacity slots hash entries
          key step index within empty earlier valid represents present
      simpa [sourceInsert, search] using
        (show WellFormed capacity
            (place capacity slots (hash key + step) key index) hash ∧
          (∀ query, lookup capacity
            (place capacity slots (hash key + step) key index)
            hash query =
              Cryptopals.IncrementalBabyTable.insertFirst
                entries key index query) ∧
          (occupied capacity
            (place capacity slots (hash key + step) key index)).card ≤
              (occupied capacity slots).card + 1 from
          ⟨nextValid, nextRepresents,
            occupied_place_card_le capacity slots (hash key + step)
              key index⟩)

/-- The source-shaped incremental baby table, including duplicate checks and
bounded collision probes. -/
def sourceBabyTable {G : Type*} [Monoid G] [DecidableEq G]
    (hash : G → ZMod capacity) (base : G) : ℕ → Slots G capacity
  | 0 => fun _ => none
  | n + 1 => sourceInsert capacity (sourceBabyTable hash base n)
      hash (base ^ n) n

theorem source_baby_table_refines {G : Type*}
    [Monoid G] [DecidableEq G]
    (hash : G → ZMod capacity) (base : G)
    (width n : ℕ) (capacityBound : 2 * width ≤ capacity)
    (within : n ≤ width) :
    WellFormed capacity (sourceBabyTable capacity hash base n) hash ∧
    (∀ query, lookup capacity (sourceBabyTable capacity hash base n)
      hash query =
        Cryptopals.IncrementalBabyTable.babyTable base n query) ∧
    (occupied capacity (sourceBabyTable capacity hash base n)).card ≤ n := by
  induction n with
  | zero =>
      constructor
      · exact empty_well_formed capacity hash
      constructor
      · intro query
        simp [sourceBabyTable, empty_lookup,
          Cryptopals.IncrementalBabyTable.babyTable]
      · simp [sourceBabyTable, occupied]
  | succ n ih =>
      obtain ⟨valid, represents, inserted⟩ := ih (by omega)
      have room :
          (occupied capacity (sourceBabyTable capacity hash base n)).card <
            capacity := by omega
      obtain ⟨nextValid, nextRepresents, nextCount⟩ :=
        source_insert_refines capacity
          (sourceBabyTable capacity hash base n) hash
          (Cryptopals.IncrementalBabyTable.babyTable base n)
          (base ^ n) n valid represents room
      constructor
      · simpa only [sourceBabyTable] using nextValid
      constructor
      · intro query
        simpa only [sourceBabyTable,
          Cryptopals.IncrementalBabyTable.babyTable]
          using nextRepresents query
      · simpa only [sourceBabyTable] using
          (show (occupied capacity
              (sourceInsert capacity
                (sourceBabyTable capacity hash base n)
                hash (base ^ n) n)).card ≤ n + 1 by omega)

theorem source_full_baby_lookup {G : Type*}
    [CommGroup G] [DecidableEq G]
    (hash : G → ZMod capacity) (base : G)
    (width : ℕ) (capacityBound : 2 * width ≤ capacity)
    (query : G) :
    lookup capacity (sourceBabyTable capacity hash base width)
      hash query =
      Cryptopals.ExecutableBoundedLog.babyLookup base width query := by
  have source := (source_baby_table_refines capacity hash base
    width width capacityBound le_rfl).2.1 query
  rw [source, Cryptopals.IncrementalBabyTable.baby_table_eq_lookup]

theorem baby_table_slots_exist {G : Type*} [Monoid G] [DecidableEq G]
    (hash : G → ZMod capacity) (base : G)
    (width n : ℕ) (capacityBound : 2 * width ≤ capacity)
    (within : n ≤ width) :
    ∃ slots : Slots G capacity,
      WellFormed capacity slots hash ∧
      (∀ query, lookup capacity slots hash query =
        Cryptopals.IncrementalBabyTable.babyTable base n query) ∧
      (occupied capacity slots).card ≤ n := by
  induction n with
  | zero =>
      refine ⟨fun _ => none, empty_well_formed capacity hash, ?_, ?_⟩
      · intro query
        simp [empty_lookup, Cryptopals.IncrementalBabyTable.babyTable]
      · simp [occupied]
  | succ n ih =>
      obtain ⟨slots, valid, represents, inserted⟩ := ih (by omega)
      have room : (occupied capacity slots).card < capacity := by omega
      obtain ⟨next, nextValid, nextRepresents, nextCount⟩ :=
        insert_step_exists capacity slots hash
          (Cryptopals.IncrementalBabyTable.babyTable base n)
          (base ^ n) n valid represents room
      refine ⟨next, nextValid, ?_, by omega⟩
      intro query
      simpa [Cryptopals.IncrementalBabyTable.babyTable]
        using nextRepresents query

theorem full_baby_lookup_slots_exist {G : Type*}
    [CommGroup G] [DecidableEq G]
    (hash : G → ZMod capacity) (base : G)
    (width : ℕ) (capacityBound : 2 * width ≤ capacity) :
    ∃ slots : Slots G capacity,
      WellFormed capacity slots hash ∧
      (∀ query, lookup capacity slots hash query =
        Cryptopals.ExecutableBoundedLog.babyLookup base width query) ∧
      (occupied capacity slots).card ≤ width := by
  obtain ⟨slots, valid, represents, inserted⟩ :=
    baby_table_slots_exist capacity hash base width width capacityBound le_rfl
  refine ⟨slots, valid, ?_, inserted⟩
  intro query
  rw [represents query,
    Cryptopals.IncrementalBabyTable.baby_table_eq_lookup]

end Cryptopals.Fault66ProbeMap
