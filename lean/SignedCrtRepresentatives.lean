import SignedCongruenceEnumeration

set_option autoImplicit false

/-! Canonical natural representatives of the complete manual signed-CRT
enumeration. Every branch has the same computed LCM period. Removing
duplicates and sorting preserve the full represented congruence set. -/
namespace Cryptopals.SignedCrtRepresentatives

open Cryptopals.SubgroupCrt57
open Cryptopals.GeneralizedCrtCorrectness
open Cryptopals.SignedCongruenceEnumeration

theorem enumerated_period (inputs selected : List Congruence) (initial : Nat)
    (member : selected ∈ enumerate inputs) : periodFrom selected initial = periodFrom inputs initial := by
  induction inputs generalizing selected initial with
  | nil =>
      have empty : selected = [] := by simpa only [enumerate, List.mem_singleton] using member
      subst selected
      rfl
  | cons input rest ih =>
      obtain ⟨residue, _, included⟩ := List.mem_flatMap.1 member
      obtain ⟨tail, tailMember, rfl⟩ := List.mem_map.1 included
      exact ih tail (initial.lcm input.2) tailMember

theorem returned_period (inputs : List Congruence) (state : State)
    (positive : PositiveModuli inputs) (member : state ∈ solve inputs) : state.2 = periodFrom inputs 1 := by
  obtain ⟨selected, included, computed⟩ := List.mem_filterMap.1 member
  have sound := run_sound selected state.1 state.2
    (enumerated_moduli_positive inputs selected positive included) computed
  exact sound.2.1.trans (enumerated_period inputs selected 1 included)

def rawRepresentatives (inputs : List Congruence) : List Nat :=
  (solve inputs).map (fun state => state.1.toNat)

def representatives (inputs : List Congruence) : List Nat :=
  (rawRepresentatives inputs).dedup.mergeSort (fun left right => decide (left ≤ right))

theorem representatives_mem (inputs : List Congruence) (value : Nat) :
    value ∈ representatives inputs ↔ value ∈ rawRepresentatives inputs := by
  simp [representatives]

theorem raw_bounded (inputs : List Congruence) (value : Nat) (positive : PositiveModuli inputs)
    (member : value ∈ rawRepresentatives inputs) : value < periodFrom inputs 1 := by
  obtain ⟨state, included, rfl⟩ := List.mem_map.1 member
  have canonical := (returned_signed_solution inputs state positive included).1
  dsimp only [Canonical] at canonical
  rw [returned_period inputs state positive included] at canonical
  omega

theorem representatives_bounded (inputs : List Congruence) (value : Nat) (positive : PositiveModuli inputs)
    (member : value ∈ representatives inputs) : value < periodFrom inputs 1 :=
  raw_bounded inputs value positive ((representatives_mem inputs value).1 member)

theorem raw_exact (inputs : List Congruence) (value : Nat) (nonempty : inputs ≠ [])
    (positive : PositiveModuli inputs) :
    value % periodFrom inputs 1 ∈ rawRepresentatives inputs ↔ SignedSatisfies (value : Int) inputs := by
  let period := periodFrom inputs 1
  constructor
  · intro member
    obtain ⟨state, included, same⟩ := List.mem_map.1 member
    have canonical := (returned_signed_solution inputs state positive included).1
    have periodEq := returned_period inputs state positive included
    have congruent : (value : Int) ≡ state.1 [ZMOD (state.2 : Int)] := by
      rw [periodEq]
      change (value : Int) % (period : Int) = state.1 % (period : Int)
      rw [← Int.natCast_mod]
      have cast : ((state.1.toNat : Nat) : Int) = state.1 := Int.toNat_of_nonneg canonical.2.1
      rw [← same, cast]
      rw [Int.emod_eq_of_lt canonical.2.1 (by simpa only [periodEq] using canonical.2.2)]
    exact (signed_solution_set (value : Int) inputs nonempty positive).2 ⟨state, included, congruent⟩
  · intro satisfies
    obtain ⟨state, included, canonical, congruent⟩ :=
      signed_solution_represented (value : Int) inputs nonempty positive satisfies
    have periodEq := returned_period inputs state positive included
    change (value : Int) % (state.2 : Int) = state.1 % (state.2 : Int) at congruent
    rw [Int.emod_eq_of_lt canonical.2.1 canonical.2.2, periodEq, ← Int.natCast_mod] at congruent
    have same : value % period = state.1.toNat := by
      simpa only [Int.toNat_natCast] using congrArg Int.toNat congruent
    apply List.mem_map.2
    exact ⟨state, included, same.symm⟩

theorem representatives_exact (inputs : List Congruence) (value : Nat) (nonempty : inputs ≠ [])
    (positive : PositiveModuli inputs) :
    value % periodFrom inputs 1 ∈ representatives inputs ↔ SignedSatisfies (value : Int) inputs := by
  rw [representatives_mem, raw_exact inputs value nonempty positive]

theorem raw_count_le (inputs : List Congruence) : (rawRepresentatives inputs).length ≤ 2 ^ inputs.length := by
  simpa only [rawRepresentatives, List.length_map] using signed_solution_count_le inputs

theorem representatives_count_le (inputs : List Congruence) :
    (representatives inputs).length ≤ 2 ^ inputs.length := by
  rw [representatives, List.length_mergeSort]
  exact (List.dedup_sublist _).length_le.trans (raw_count_le inputs)

end Cryptopals.SignedCrtRepresentatives
