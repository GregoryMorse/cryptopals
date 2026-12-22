import CheckIntervalGrowth

/-! Signed arithmetic of closed integer ranges. Model the quotient
    and remainder of truncation toward zero separately from floors. -/

set_option autoImplicit false

namespace Cryptopals.HostRounding

open PaddingIntervals PaddingOracleHostRefine

variable {a d l u i : ℤ}

def roundDown (a d : ℤ) := if a.tmod d < 0 then a.tdiv d - 1 else a.tdiv d

def roundUp (a d : ℤ) := if 0 < a.tmod d then a.tdiv d + 1 else a.tdiv d

theorem remainder (a : ℤ) (pos : 0 < d) :
    -d < a.tmod d ∧ a.tmod d < d ∧ a.tmod d + a.tdiv d * d = a := by
  have neg := Int.tmod_lt_of_pos (-a) pos
  rw [Int.neg_tmod] at neg
  exact ⟨by omega,Int.tmod_lt_of_pos a pos,Int.tmod_add_tdiv_mul _ _⟩

theorem floor (a : ℤ) (pos : 0 < d) : roundDown a d = a / d := by
  obtain ⟨_,_,_⟩ := remainder a pos
  symm
  rw [Int.ediv_eq_iff_of_pos pos,roundDown]
  split
  · rw [Int.sub_mul, Int.one_mul]
    omega
  · omega

theorem ceiling (a : ℤ) (pos : 0 < d) : roundUp a d = ceilDiv a d := by
  rw [ceilDiv,← floor (-a) pos,roundDown,Int.neg_tmod,Int.neg_tdiv,roundUp]
  split <;> split <;> omega

theorem exact (a : ℤ) (pos : 0 < d) :
    roundDown a d ≤ roundUp a d ∧ roundUp a d ≤ roundDown a d + 1 ∧
    (roundDown a d = roundUp a d ↔ d ∣ a) := by
  have div : a.tmod d = 0 ↔ d ∣ a := by
    constructor
    · intro h
      have eq := (remainder a pos).2.2
      rw [h,Int.zero_add,Int.mul_comm] at eq
      exact ⟨_,eq.symm⟩
    · rintro ⟨k,rfl⟩
      simp
  unfold roundDown roundUp
  rw [← div]
  split <;> split <;> omega

theorem next_bound (lo hi : ℤ) :
    (hi+1-lo).toNat = (hi-lo+1).toNat ∧
    ((hi+1-lo).toNat = 0 ↔ hi < lo) := by omega

/-- The state of an increasing cursor before the first comparison,
    at every intermediate comparison and at its final failed test. -/
inductive Seek (l u : ℤ) : ℕ → ℤ → Prop
  | start : Seek l u 0 l
  | more {k : ℕ} {i : ℤ} (here : Seek l u k i) (within : i ≤ u) :
      Seek l u (k+1) (i+1)

theorem seek_iff {k : ℕ} : Seek l u k i ↔ i = l+k ∧ k ≤ (u-l+1).toNat := by
  constructor
  · intro step
    induction step with
    | start => simp
    | more _ ok ih => omega
  · rintro ⟨rfl,bound⟩
    induction k with
    | zero => simpa using Seek.start (l := l) (u := u)
    | succ k ih =>
      have prior := ih (by omega)
      have next := prior.more (by omega)
      simpa only [Int.natCast_succ,← Int.add_assoc] using next

theorem seek_guard {k : ℕ} (here : Seek l u k i) :
    (i ≤ u ↔ k < (intRange l u).length) ∧
    (u < i ↔ k = (intRange l u).length) := by
  have pos := seek_iff.mp here
  simp only [intRange,List.length_map,List.length_range]
  omega

theorem seek_value {k : ℕ} (here : Seek l u k i) (inside : i ≤ u) :
    (intRange l u)[k]? = some i := by
  have valid := (seek_guard here).1.mp inside
  unfold intRange at valid ⊢
  rw [List.getElem?_eq_getElem valid,List.getElem_map,List.getElem_range,
    (seek_iff.mp here).1]

theorem complete (l u : ℤ) :
    Seek l u (intRange l u).length (max l (u+1)) ∧ u < max l (u+1) := by
  rw [seek_iff]
  simp only [intRange,List.length_map,List.length_range]
  omega

theorem empty (l u : ℤ) : intRange l u = [] ↔ u < l := by
  rw [← List.length_eq_zero_iff]
  simp only [intRange,List.length_map,List.length_range]
  omega

theorem endpoints (left right lo hi : ℤ) (pos : 0 < d) :
    let a := max left (roundUp lo d)
    let z := min right (roundDown hi d)
    (a,z) = (max left (ceilDiv lo d),min right (hi/d)) ∧
      (∀ i, a ≤ i ∧ i ≤ z ↔ left ≤ i ∧ i ≤ right ∧ lo ≤ i*d ∧ i*d ≤ hi) := by
  simp only [floor _ pos,ceiling _ pos]
  refine ⟨trivial,fun x => ?_⟩
  rw [max_le_iff,le_min_iff,ceiling_division _ _ _ pos,Int.le_ediv_iff_mul_le pos]
  tauto

#print axioms remainder
#print axioms floor
#print axioms ceiling
#print axioms exact
#print axioms next_bound
#print axioms seek_iff
#print axioms seek_guard
#print axioms seek_value
#print axioms complete
#print axioms empty
#print axioms endpoints

end Cryptopals.HostRounding
