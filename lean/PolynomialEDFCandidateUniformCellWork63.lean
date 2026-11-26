import PolynomialEDFCandidateCellWork63

set_option autoImplicit false

namespace Cryptopals.PolynomialEDFCandidateUniformCellWork63

open GF128WordEDF GF128WordPolynomial GF128WordDivision GF128WordTrace
open GF128WordTraceLength63 PolynomialEDFCandidateCellWork63

theorem scan_order_power_lt (size : Nat) (pair : Nat × Fin 128)
    (present : pair ∈ scanOrder size) : pair.1 < size := by
  simp only [scanOrder, List.mem_flatMap] at present
  obtain ⟨power, inPowers, inBits⟩ := present
  have inRange : power ∈ List.range size :=
    (List.mem_filter.mp inPowers).1
  have powerBound := List.mem_range.mp inRange
  obtain ⟨bit, _, pairEq⟩ := List.mem_map.mp inBits
  have firstEq : pair.1 = power := by cases pairEq; rfl
  omega

theorem scanned_seed_length_le (state : EDFBucket)
    (pair : Nat × Fin 128)
    (present : pair ∈ scanOrder ((trimWords state.value).length - 1)) :
    (basisMonomialWords pair.1 pair.2).length ≤ state.value.length := by
  have powerBound := scan_order_power_lt _ pair present
  have trimBound := trimWords_length_le state.value
  rw [basisMonomialWords_eq_replicate]
  simp only [List.length_append, List.length_replicate, List.length_singleton]
  omega

/-- A tested EDF candidate has a uniform division-cell bound determined by
    its bucket length and trace degree, independent of its scan position. -/
theorem scanned_candidate_cells_le (state : EDFBucket)
    (pair : Nat × Fin 128)
    (present : pair ∈ scanOrder ((trimWords state.value).length - 1)) :
    (candidateWithCells state pair.1 pair.2).2 ≤
      state.value.length *
        (state.value.length * state.value.length +
          2 * state.value.length + 1) +
      (128 * state.degree) * ((2 * state.value.length) *
        (state.value.length * (2 * state.value.length) +
          4 * state.value.length + 1)) +
      state.value.length * (state.value.length *
        (state.value.length * state.value.length +
          2 * state.value.length + 1)) := by
  let seedLength := (basisMonomialWords pair.1 pair.2).length
  let modulusLength := state.value.length
  have seedBound : seedLength ≤ modulusLength :=
    scanned_seed_length_le state pair present
  have candidate := candidate_with_cells_le state pair.1 pair.2
  have productBound := Nat.mul_le_mul_left modulusLength seedBound
  have innerBound :
      modulusLength * seedLength + 2 * seedLength + 1 ≤
        modulusLength * modulusLength + 2 * modulusLength + 1 := by omega
  have firstScaled := Nat.mul_le_mul_right
    (modulusLength * seedLength + 2 * seedLength + 1) seedBound
  have secondScaled := Nat.mul_le_mul_left modulusLength innerBound
  have seedCost := firstScaled.trans secondScaled
  dsimp [seedLength, modulusLength] at candidate seedCost ⊢
  omega

end Cryptopals.PolynomialEDFCandidateUniformCellWork63
