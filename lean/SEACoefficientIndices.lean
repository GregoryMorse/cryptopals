import Mathlib.Tactic

set_option autoImplicit false

/-! Exact finite indices of the two coefficient recurrences. Cubic rows
keep every term, including zero future cells. Counts and native index
allowances follow from the original auxiliary level. -/
namespace Cryptopals.SEACoefficientIndices

def degree (ell : Nat) : Nat := (ell-1)/2
def terms (ell : Nat) : Nat := degree ell-1

def linear (k : Nat) : List Nat := (List.range (k-2)).map (·+1)
def square (n : Nat) : List Nat := (List.range (n-1)).map (·+1)
def cube (n : Nat) : List (Nat×Nat) :=
  (List.range (n+1)).flatMap fun i => (List.range (n-i+1)).map fun j => (i,j)

theorem linear_length (k : Nat) : (linear k).length=k-2 := by simp [linear]
theorem square_length (n : Nat) : (square n).length=n-1 := by simp [square]

theorem linear_member (k h : Nat) : h∈linear k ↔ 1 ≤ h ∧ h<k-1 := by
  simp only [linear,List.mem_map,List.mem_range]
  constructor
  · rintro ⟨i,bound,rfl⟩; omega
  · rintro ⟨positive,bound⟩
    exact ⟨h-1,by omega,by omega⟩

theorem linear_operands (k h : Nat) (member : h∈linear k) :
    1 ≤ h ∧ h<k ∧ 1 ≤ k-1-h ∧ k-1-h<k := by
  have range := (linear_member k h).mp member
  omega

theorem square_member (n i : Nat) : i∈square n ↔ 1 ≤ i ∧ i<n := by
  simp only [square,List.mem_map,List.mem_range]
  constructor
  · rintro ⟨j,bound,rfl⟩; omega
  · rintro ⟨positive,bound⟩
    exact ⟨i-1,by omega,by omega⟩

theorem square_operands (n i : Nat) (member : i∈square n) :
    1 ≤ i ∧ i<n ∧ 1 ≤ n-i ∧ n-i<n := by
  have range := (square_member n i).mp member
  omega

theorem cube_member (n i j : Nat) : (i,j)∈cube n ↔ i+j ≤ n := by
  simp only [cube,List.mem_flatMap,List.mem_map,List.mem_range,Prod.mk.injEq]
  constructor
  · rintro ⟨a,ha,b,hb,same⟩
    obtain ⟨rfl,rfl⟩ := same
    omega
  · intro bound
    exact ⟨i,by omega,j,by omega,⟨rfl,rfl⟩⟩

theorem cube_operands (n i j : Nat) (member : (i,j)∈cube n) :
    i ≤ n ∧ j ≤ n ∧ n-i-j ≤ n ∧ i+j+(n-i-j)=n := by
  have bound := (cube_member n i j).mp member
  omega

theorem cube_unique (n : Nat) : (cube n).Nodup := by
  apply List.nodup_flatMap.mpr
  constructor
  · intro i _
    exact (List.nodup_range).map (fun a b same => congrArg Prod.snd same)
  · apply (List.nodup_range (n:=n+1)).imp
    intro i j different pair left right
    obtain ⟨a,_,first⟩ := List.mem_map.mp left
    obtain ⟨b,_,second⟩ := List.mem_map.mp right
    exact different (congrArg Prod.fst (first.trans second.symm))

private theorem sum_map_range (n : Nat) (f : Nat→Nat) :
    ((List.range n).map f).sum=∑ i∈Finset.range n,f i := by
  induction n with
  | zero => simp
  | succ n ih => simp [List.range_succ,Finset.sum_range_succ,ih]

theorem cube_length_sum (n : Nat) : (cube n).length=∑ i∈Finset.range (n+1),(i+1) := by
  simp only [cube,List.length_flatMap,List.length_map,List.length_range]
  rw [sum_map_range]
  simpa only [Nat.add_sub_cancel] using Finset.sum_range_reflect (fun i : Nat => i+1) (n+1)

theorem cube_length_exact (n : Nat) : 2*(cube n).length=(n+1)*(n+2) := by
  rw [cube_length_sum]
  have sum := Finset.sum_range_id_mul_two (n+1)
  have parts : (∑ i∈Finset.range (n+1),(i+1))=(∑ i∈Finset.range (n+1),i)+(n+1) := by
    simp [Finset.sum_add_distrib]
  rw [parts]
  simp only [Nat.add_sub_cancel] at sum
  nlinarith

theorem cube_capacity (n : Nat) : (cube n).length ≤ (n+1)^2 := by
  have exactCount := cube_length_exact n
  nlinarith

def cubicVisits (count : Nat) : Nat := ∑ i∈Finset.range count,(cube (i+2)).length

theorem cubic_visits_exact (count : Nat) :
    6*cubicVisits count=count*(count^2+9*count+26) := by
  induction count with
  | zero => simp [cubicVisits]
  | succ count ih =>
      have row := cube_length_exact (count+2)
      simp only [cubicVisits,Finset.sum_range_succ] at *
      nlinarith

theorem cubic_visits_bound (count : Nat) : cubicVisits count ≤ (count+3)^3 := by
  have exactCount := cubic_visits_exact count
  nlinarith

theorem degree_positive (ell : Nat) (large : 3 ≤ ell) : 1 ≤ degree ell := by
  unfold degree
  omega

theorem degree_split (ell : Nat) (odd : ell%2=1) : 2*degree ell+1=ell := by
  unfold degree
  omega

theorem terms_length (ell : Nat) (large : 3 ≤ ell) : terms ell+1=degree ell := by
  have positive := degree_positive ell large
  unfold terms
  omega

theorem native_array_lengths (ell limit : Nat) (large : 3 ≤ ell) (odd : ell%2=1) (fits : ell ≤ limit) :
    terms ell+1 ≤ limit ∧ terms ell+2 ≤ limit ∧ degree ell+1 ≤ limit := by
  have split := degree_split ell odd
  have positive := degree_positive ell large
  unfold terms
  omega

theorem native_direct_row (ell limit k h : Nat) (large : 3 ≤ ell) (odd : ell%2=1)
    (fits : ell ≤ limit) (row : k ≤ terms ell) (member : h∈linear k) :
    k+1 ≤ limit ∧ k-2 ≤ limit ∧ 2*k+3 ≤ limit ∧ h+1 ≤ limit ∧ k-1-h ≤ limit := by
  have split := degree_split ell odd
  have positive := degree_positive ell large
  have operands := linear_operands k h member
  unfold terms at row
  omega

theorem native_ode_row (ell limit n i j : Nat) (large : 3 ≤ ell) (odd : ell%2=1)
    (fits : ell ≤ limit) (row : n ≤ terms ell+1) (member : (i,j)∈cube n) :
    n+1 ≤ limit ∧ 2*n+1 ≤ limit ∧ i+1 ≤ limit ∧ n-i+1 ≤ limit ∧ j+1 ≤ limit ∧ n-i-j ≤ limit := by
  have split := degree_split ell odd
  have positive := degree_positive ell large
  have length := terms_length ell large
  have operands := cube_operands n i j member
  rw [length] at row
  omega

end Cryptopals.SEACoefficientIndices
