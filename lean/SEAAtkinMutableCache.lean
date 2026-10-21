import SEAAtkinSourceCache

set_option autoImplicit false

/-! A persistent, low-first Atkin Frobenius cache. The imperative hosts
append one composition of the previous last entry when a new bit position
is requested. This module proves that each append is the next source tower
entry, so earlier cached entries need not be recomputed. -/
namespace Cryptopals.SEAAtkinMutableCache

open SEAAtkinSourceCache SEAAtkinIntegerCompose

noncomputable def towerPrefix (p : Nat) [Fact (Nat.Prime p)]
    (modulusLow : List Int) (count : Nat) : List (List Int) :=
  (List.range count).map (sourceTower p modulusLow)

noncomputable def growCache (p : Nat) [Fact (Nat.Prime p)]
    (modulusLow : List Int) (powers : List (List Int)) :
    List (List Int) :=
  powers ++ [integerCompose p modulusLow powers.getLast! powers.getLast!]

theorem tower_prefix_succ (p : Nat) [Fact (Nat.Prime p)]
    (modulusLow : List Int) (count : Nat) :
    towerPrefix p modulusLow (count + 1) =
      towerPrefix p modulusLow count ++ [sourceTower p modulusLow count] := by
  simp [towerPrefix, List.range_succ]

theorem tower_prefix_length (p : Nat) [Fact (Nat.Prime p)]
    (modulusLow : List Int) (count : Nat) :
    (towerPrefix p modulusLow count).length = count := by
  simp [towerPrefix]

theorem tower_prefix_last (p : Nat) [Fact (Nat.Prime p)]
    (modulusLow : List Int) (bit : Nat) :
    (towerPrefix p modulusLow (bit + 1)).getLast! =
      sourceTower p modulusLow bit := by
  rw [tower_prefix_succ]
  simp

theorem tower_prefix_index (p : Nat) [Fact (Nat.Prime p)]
    (modulusLow : List Int) (bit : Nat) :
    (towerPrefix p modulusLow (bit + 1))[bit]! =
      sourceTower p modulusLow bit := by
  rw [tower_prefix_succ]
  simp [tower_prefix_length]

theorem tower_prefix_index_of_lt (p : Nat) [Fact (Nat.Prime p)]
    (modulusLow : List Int) (count bit : Nat) (h : bit < count) :
    (towerPrefix p modulusLow count)[bit]! =
      sourceTower p modulusLow bit := by
  simp [towerPrefix, h]

theorem grow_tower_prefix (p : Nat) [Fact (Nat.Prime p)]
    (modulusLow : List Int) (bit : Nat) :
    growCache p modulusLow (towerPrefix p modulusLow (bit + 1)) =
      towerPrefix p modulusLow (bit + 2) := by
  rw [tower_prefix_succ p modulusLow (bit + 1)]
  simp only [growCache, tower_prefix_last]
  congr 1

/-- The source loop tests `bit == powers.length`, appends a square only in
that case, and then uses the entry for the current bit. Under the cache
invariant this entry is the new last cell. -/
noncomputable def cacheStep (p : Nat) [Fact (Nat.Prime p)]
    (modulusLow : List Int) (bit : Nat)
    (powers : List (List Int)) (selected : Bool)
    (accumulator : List Int) : List (List Int) × List Int :=
  let nextPowers :=
    if bit = powers.length then growCache p modulusLow powers else powers
  (nextPowers,
    if selected then integerCompose p modulusLow nextPowers[bit]! accumulator
    else accumulator)

theorem cache_step_prefix (p : Nat) [Fact (Nat.Prime p)]
    (modulusLow : List Int) (bit : Nat)
    (selected : Bool) (accumulator : List Int) :
    cacheStep p modulusLow bit
      (towerPrefix p modulusLow (max 1 bit)) selected accumulator =
        (towerPrefix p modulusLow (bit + 1),
          if selected then integerCompose p modulusLow
            (sourceTower p modulusLow bit) accumulator else accumulator) := by
  cases bit with
  | zero =>
      simp [cacheStep, tower_prefix_length, tower_prefix_succ]
  | succ bit =>
      simp only [max_eq_right (by omega : 1 ≤ bit + 1)]
      simp only [cacheStep, tower_prefix_length, ite_true,
        grow_tower_prefix, tower_prefix_index]

/-- A longer cache left by an earlier call is preserved until a newly
requested bit reaches its current length. -/
theorem cache_step_from_prefix (p : Nat) [Fact (Nat.Prime p)]
    (modulusLow : List Int) (bit count : Nat)
    (selected : Bool) (accumulator : List Int)
    (ready : bit ≤ count) (nonempty : 0 < count) :
    cacheStep p modulusLow bit
      (towerPrefix p modulusLow count) selected accumulator =
        (towerPrefix p modulusLow (max count (bit + 1)),
          if selected then integerCompose p modulusLow
            (sourceTower p modulusLow bit) accumulator else accumulator) := by
  rcases lt_or_eq_of_le ready with before | atEnd
  · have notEnd : bit ≠ count := by omega
    have keeps : max count (bit + 1) = count := by omega
    simp [cacheStep, tower_prefix_length, notEnd, keeps,
      tower_prefix_index_of_lt p modulusLow count bit before]
  · subst count
    cases bit with
    | zero => omega
    | succ previous =>
        have grows : max (previous + 1) (previous + 1 + 1) =
            previous + 1 + 1 := by omega
        simp only [grows, cacheStep, tower_prefix_length, ite_true,
          grow_tower_prefix, tower_prefix_index]

/-- A functional model of the mutable `powers` list and the bit-scan loop
shared by the Python and C# Atkin implementations. -/
noncomputable def hostScanBits (p : Nat) [Fact (Nat.Prime p)]
    (modulusLow : List Int) (bit : Nat) :
    List Bool → List (List Int) → List Int → List (List Int) × List Int
  | [], powers, accumulator => (powers, accumulator)
  | selected :: rest, powers, accumulator =>
      let next := cacheStep p modulusLow bit powers selected accumulator
      hostScanBits p modulusLow (bit + 1) rest next.1 next.2

theorem host_scan_matches_source (p : Nat) [Fact (Nat.Prime p)]
    (modulusLow : List Int) (bit : Nat)
    (bits : List Bool) (accumulator : List Int) :
    hostScanBits p modulusLow bit bits
      (towerPrefix p modulusLow (max 1 bit)) accumulator =
        (towerPrefix p modulusLow (max 1 (bit + bits.length)),
          sourceScanBits p modulusLow bit bits accumulator) := by
  induction bits generalizing bit accumulator with
  | nil => simp [hostScanBits, sourceScanBits]
  | cons selected rest ih =>
      simp only [hostScanBits, sourceScanBits, List.length_cons]
      rw [cache_step_prefix]
      simpa only [max_eq_right (by omega : 1 ≤ bit + 1),
        Nat.add_assoc, Nat.add_comm, Nat.add_left_comm] using
        ih (bit + 1)
          (if selected then integerCompose p modulusLow
            (sourceTower p modulusLow bit) accumulator else accumulator)

/-- A call can begin with the longer cache left by any earlier calls.
No entry is discarded or recomputed, and the bit-selected output is
independent of the prior cache length. -/
theorem host_scan_from_prefix (p : Nat) [Fact (Nat.Prime p)]
    (modulusLow : List Int) (bit count : Nat)
    (bits : List Bool) (accumulator : List Int)
    (ready : bit ≤ count) (nonempty : 0 < count) :
    hostScanBits p modulusLow bit bits
      (towerPrefix p modulusLow count) accumulator =
        (towerPrefix p modulusLow (max count (bit + bits.length)),
          sourceScanBits p modulusLow bit bits accumulator) := by
  induction bits generalizing bit count accumulator with
  | nil =>
      have width : max count bit = count := by omega
      simp [hostScanBits, sourceScanBits, width]
  | cons selected rest ih =>
      simp only [hostScanBits, sourceScanBits, List.length_cons]
      rw [cache_step_from_prefix p modulusLow bit count
        selected accumulator ready nonempty]
      have nextReady : bit + 1 ≤ max count (bit + 1) := by omega
      have nextNonempty : 0 < max count (bit + 1) := by omega
      have next := ih (bit + 1) (max count (bit + 1))
        (if selected then integerCompose p modulusLow
          (sourceTower p modulusLow bit) accumulator else accumulator)
        nextReady nextNonempty
      have width :
          max (max count (bit + 1)) (bit + 1 + rest.length) =
            max count (bit + (rest.length + 1)) := by omega
      simpa only [width] using next

theorem host_scan_reused_cache (p : Nat) [Fact (Nat.Prime p)]
    (modulusLow : List Int) (count iterations : Nat)
    (nonempty : 0 < count) :
    hostScanBits p modulusLow 0 iterations.bits
      (towerPrefix p modulusLow count) [0, 1] =
        (towerPrefix p modulusLow (max count iterations.bits.length),
          sourcePower p modulusLow iterations) := by
  simpa only [sourcePower, Nat.zero_add] using
    host_scan_from_prefix p modulusLow 0 count iterations.bits
      [0, 1] (Nat.zero_le count) nonempty

/-- Consecutive host calls share the same mutable list while returning
one Frobenius polynomial per requested iteration count. -/
noncomputable def hostCalls (p : Nat) [Fact (Nat.Prime p)]
    (modulusLow : List Int) :
    List Nat → List (List Int) → List (List Int) × List (List Int)
  | [], powers => (powers, [])
  | iterations :: rest, powers =>
      let current := hostScanBits p modulusLow 0 iterations.bits powers [0, 1]
      let later := hostCalls p modulusLow rest current.1
      (later.1, current.2 :: later.2)

theorem host_calls_reuse_prefix (p : Nat) [Fact (Nat.Prime p)]
    (modulusLow : List Int) (iterations : List Nat)
    (count : Nat) (nonempty : 0 < count) :
    ∃ finalCount : Nat, count ≤ finalCount ∧
      hostCalls p modulusLow iterations (towerPrefix p modulusLow count) =
        (towerPrefix p modulusLow finalCount,
          iterations.map (sourcePower p modulusLow)) := by
  induction iterations generalizing count with
  | nil =>
      exact ⟨count, Nat.le_refl count, rfl⟩
  | cons current rest ih =>
      let nextCount := max count current.bits.length
      have nextNonempty : 0 < nextCount := by
        dsimp [nextCount]
        omega
      obtain ⟨finalCount, finalBound, finalResult⟩ :=
        ih nextCount nextNonempty
      refine ⟨finalCount, ?_, ?_⟩
      · exact le_trans (le_max_left count current.bits.length) finalBound
      · simp only [hostCalls, List.map_cons]
        rw [host_scan_reused_cache p modulusLow count current nonempty]
        dsimp only [nextCount] at finalResult
        rw [finalResult]

noncomputable def hostPower (p : Nat) [Fact (Nat.Prime p)]
    (modulusLow : List Int) (iterations : Nat) : List Int :=
  (hostScanBits p modulusLow 0 iterations.bits
    [sourceTower p modulusLow 0] [0, 1]).2

theorem host_power_eq_source_power (p : Nat) [Fact (Nat.Prime p)]
    (modulusLow : List Int) (iterations : Nat) :
    hostPower p modulusLow iterations =
      sourcePower p modulusLow iterations := by
  have exact := host_scan_matches_source p modulusLow 0
    iterations.bits [0, 1]
  simpa [hostPower, sourcePower, towerPrefix] using congrArg Prod.snd exact

end Cryptopals.SEAAtkinMutableCache
