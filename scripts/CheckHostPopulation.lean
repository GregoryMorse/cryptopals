import CheckHostPositions

/-! The two signed accumulation orders. The full sum may exceed a
    machine word. Only the small-list decision is invariant under the
    early break. The enumeration result below is ordered, with duplicates. -/

set_option autoImplicit false

namespace Cryptopals.HostPopulation

open LiveTrace LiveBank IntervalStorage PaddingIntervals
open PaddingSourceController PaddingOracleSourceTrace PaddingPublicIntervalReadout47

variable {xs : List Interval} {p : Interval} {n b d v bits len initial budget : ℕ}

def weight (p : Interval) := p.2-p.1+1

def full (xs : List Interval) := (xs.map weight).sum

def partialSum (a : ℤ) : List Interval → ℤ
  | [] => a
  | p::rest =>
    let s := a + weight p
    if 3 < s then s else partialSum s rest

theorem term (positive : 0 < p.1) (ordered : p.1 ≤ p.2) :
    weight p = (intervalCard p : ℤ) ∧ 0 < weight p := by
  unfold weight intervalCard
  omega

theorem exact_total (digits : Digits d xs) : full xs = (intervalTotal xs : ℤ) := by
  induction xs with
  | nil => rfl
  | cons p rest ih =>
    obtain ⟨pos,le,_⟩ := digits p List.mem_cons_self
    have tail : Digits d rest := fun a ha => digits a (List.mem_cons_of_mem _ ha)
    change weight p + full rest = ((intervalCard p + intervalTotal rest : ℕ) : ℤ)
    rw [ih tail,(term pos le).1,Int.natCast_add]

theorem break_spec (digits : Digits d xs) (a : ℤ) :
    partialSum a xs ≤ a + full xs ∧
    (partialSum a xs = a + full xs ∨ 3 < partialSum a xs) := by
  induction xs generalizing a with
  | nil => simp [partialSum,full]
  | cons p rest ih =>
    obtain ⟨pos,le,_⟩ := digits p List.mem_cons_self
    have tail : Digits d rest := fun x hx => digits x (List.mem_cons_of_mem _ hx)
    have nonneg : 0 ≤ full rest := by rw [exact_total tail]; omega
    rw [partialSum,show full (p::rest) = weight p+full rest from rfl,← Int.add_assoc]
    split
    · exact ⟨by omega,.inr (by omega)⟩
    · exact ih tail _

theorem guards (digits : Digits d xs) :
    (full xs ≤ 3 ↔ intervalTotal xs ≤ 3) ∧
    (partialSum 0 xs ≤ 3 ↔ intervalTotal xs ≤ 3) ∧
    (intervalTotal xs ≤ 3 → partialSum 0 xs = full xs) := by
  have facts := break_spec digits 0
  have eq := exact_total digits
  omega

theorem break_distinct :
    partialSum 0 [(1,4),(7,7)] = 4 ∧ full [(1,4),(7,7)] = 5 := by decide

/-- Iteration starts at the lower endpoint and visits each integer
    through the upper endpoint before advancing to the next range. -/
def values (p : Interval) :=
  (List.range (weight p).toNat).map (fun i : ℕ => p.1 + (i : ℤ))

theorem enumerate_one (positive : 0 < p.1) (ordered : p.1 ≤ p.2) :
    values p = (intervalValues p).map Int.ofNat := by
  rw [values,(term positive ordered).1,Int.toNat_natCast]
  unfold intervalValues natIntervalValues intervalCard
  rw [List.map_map]
  apply List.map_congr_left
  intro i _
  simp only [Function.comp_apply,Int.ofNat_eq_natCast,Int.natCast_add]
  omega

theorem enumerate_all (digits : Digits d xs) :
    xs.flatMap values = (intervalValuesAll xs).map Int.ofNat := by
  induction xs with
  | nil => rfl
  | cons p rest ih =>
    obtain ⟨pos,le,_⟩ := digits p List.mem_cons_self
    have tail : Digits d rest := fun a ha => digits a (List.mem_cons_of_mem _ ha)
    rw [List.flatMap_cons,enumerate_one pos le,ih tail]
    simp only [intervalValuesAll,List.flatMap_cons,List.map_append]

theorem all_inside (digits : Digits d xs) (room : 2^d ≤ n) :
    ∀ z ∈ intervalValuesAll xs, z < n := by
  intro z hz
  obtain ⟨pair,hp,mem⟩ := List.mem_flatMap.mp hz
  obtain ⟨_,_,_⟩ := digits pair hp
  have inside := (mem_nat_interval_values pair.1.toNat pair.2.toNat z (by omega)).mp mem
  omega

theorem no_filter {zs : List ℕ} (inside : ∀ z ∈ zs, z < n) :
    (canonicalValues n zs).map Fin.val = zs := by
  induction zs with
  | nil => rfl
  | cons z rest ih =>
    have head := inside z List.mem_cons_self
    have tail := ih (fun a ha => inside a (List.mem_cons_of_mem _ ha))
    simp [canonicalValues,head] at tail ⊢
    exact tail

def Agreement (n : ℕ) (xs : List Interval) :=
  full xs = (intervalTotal xs : ℤ) ∧
  (partialSum 0 xs ≤ 3 ↔ intervalTotal xs ≤ 3) ∧
  (intervalTotal xs ≤ 3 →
    partialSum 0 xs = full xs ∧ (xs.flatMap values).length ≤ 3 ∧
    xs.flatMap values = (intervalCandidateList n xs).map (fun z => (z.val : ℤ)))

theorem population (digits : Digits d xs) (room : 2^d ≤ n) : Agreement n xs := by
  have spec := guards digits
  refine ⟨exact_total digits,spec.2.1,fun small => ⟨spec.2.2 small,?_,?_⟩⟩
  · rw [enumerate_all digits,List.length_map,interval_values_length]
    exact small
  · have eq : (intervalCandidateList n xs).map Fin.val = intervalValuesAll xs :=
      no_filter (all_inside digits room)
    rw [enumerate_all digits,← eq,List.map_map]
    rfl

theorem each_list {f : ℤ → Bool} {e x : ℕ} {steps : List Step}
    (h : Size n b d v bits len) (route : Route f n e x b initial budget d v steps) :
    ∀ now tail, At (initialState b initial) steps now tail → Agreement n now.intervals := by
  intro now tail here
  have ok := (route.2.2.2.2.2.2 now tail here).1
  have fits : Fits d now := by cases tail <;> exact ok.old
  have width := h.width
  have full := h.full
  exact population fits.endpoints (by omega)

#print axioms term
#print axioms exact_total
#print axioms break_spec
#print axioms guards
#print axioms break_distinct
#print axioms enumerate_one
#print axioms enumerate_all
#print axioms all_inside
#print axioms no_filter
#print axioms population
#print axioms each_list

end Cryptopals.HostPopulation
