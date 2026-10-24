import GeneralizedCrtCorrectness

set_option autoImplicit false

/-! Finite sign choices and compatible generalized CRT combinations.
The construction is over arbitrary integer congruences; it uses no curve,
oracle, hashing or probability assumptions. -/
namespace Cryptopals.SignedCongruenceEnumeration

open SubgroupCrt57
open GeneralizedCrtCorrectness

def signOptions (residue : Int) (modulus : Nat) : List Int :=
  let positive := residue % (modulus : Int)
  let negative := (-residue) % (modulus : Int)
  if positive = negative then [positive] else [positive, negative]

theorem mem_sign_options (residue value : Int) (modulus : Nat) :
    value ∈ signOptions residue modulus ↔
      value = residue % (modulus : Int) ∨ value = (-residue) % (modulus : Int) := by
  by_cases same : residue % (modulus : Int) = (-residue) % (modulus : Int)
  · simp [signOptions, same]
  · simp [signOptions, same]

theorem sign_options_length_le (residue : Int) (modulus : Nat) :
    (signOptions residue modulus).length ≤ 2 := by
  dsimp only [signOptions]
  split_ifs <;> simp

theorem zero_has_one_sign (modulus : Nat) : signOptions 0 modulus = [0] := by
  simp [signOptions]

theorem self_inverse_has_one_sign (residue : Int) (modulus : Nat)
    (selfInverse : residue % (modulus : Int) = (-residue) % (modulus : Int)) :
    signOptions residue modulus = [residue % (modulus : Int)] := by
  simp [signOptions, selfInverse]

def enumerate : List Congruence → List (List Congruence)
  | [] => [[]]
  | input :: rest =>
      (signOptions input.1 input.2).flatMap (fun residue =>
        (enumerate rest).map (fun tail => (residue, input.2) :: tail))

def SignedSatisfies (value : Int) (inputs : List Congruence) : Prop :=
  ∀ input ∈ inputs,
    value ≡ input.1 [ZMOD (input.2 : Int)] ∨ value ≡ -input.1 [ZMOD (input.2 : Int)]

theorem enumerate_length_le (inputs : List Congruence) :
    (enumerate inputs).length ≤ 2 ^ inputs.length := by
  induction inputs with
  | nil => simp [enumerate]
  | cons input rest ih =>
      have options := sign_options_length_le input.1 input.2
      have lengthEq : (enumerate (input :: rest)).length =
          (signOptions input.1 input.2).length * (enumerate rest).length := by
        simp [enumerate, List.length_flatMap, List.sum_replicate, Nat.mul_comm]
      rw [lengthEq, List.length_cons, pow_succ]
      exact (Nat.mul_le_mul options ih).trans_eq (Nat.mul_comm _ _)

theorem enumerated_moduli_positive (inputs selected : List Congruence)
    (positive : PositiveModuli inputs) (member : selected ∈ enumerate inputs) :
    PositiveModuli selected := by
  induction inputs generalizing selected with
  | nil =>
      have empty : selected = [] := by simpa [enumerate] using member
      simp [empty, PositiveModuli]
  | cons input rest ih =>
      obtain ⟨residue, _, tailMember⟩ := List.mem_flatMap.mp member
      obtain ⟨tail, included, rfl⟩ := List.mem_map.mp tailMember
      have tailPositive := ih tail
        (fun value found => positive value (by simp [found])) included
      intro value found
      rcases List.mem_cons.mp found with rfl | later
      · exact positive input (by simp)
      · exact tailPositive value later

theorem enumeration_covers (value : Int) (inputs : List Congruence)
    (satisfies : SignedSatisfies value inputs) :
    ∃ selected ∈ enumerate inputs, Satisfies value selected := by
  induction inputs with
  | nil => exact ⟨[], by simp [enumerate], by simp [Satisfies]⟩
  | cons input rest ih =>
      obtain ⟨tail, tailMember, tailCorrect⟩ :=
        ih (fun test member => satisfies test (by simp [member]))
      have pick : ∃ residue ∈ signOptions input.1 input.2,
          value ≡ residue [ZMOD (input.2 : Int)] := by
        rcases satisfies input (by simp) with positive | negative
        · exact ⟨input.1 % (input.2 : Int), (mem_sign_options _ _ _).mpr (Or.inl rfl),
            positive.trans (Int.mod_modEq input.1 _).symm⟩
        · exact ⟨(-input.1) % (input.2 : Int), (mem_sign_options _ _ _).mpr (Or.inr rfl),
            negative.trans (Int.mod_modEq (-input.1) _).symm⟩
      obtain ⟨residue, residueMember, correct⟩ := pick
      refine ⟨(residue, input.2) :: tail, ?_, ?_⟩
      · exact List.mem_flatMap.mpr ⟨residue, residueMember,
          List.mem_map.mpr ⟨tail, tailMember, rfl⟩⟩
      · intro test member
        rcases List.mem_cons.mp member with rfl | later
        · exact correct
        · exact tailCorrect test later

theorem enumeration_sound (value : Int) (inputs selected : List Congruence)
    (member : selected ∈ enumerate inputs) (satisfies : Satisfies value selected) :
    SignedSatisfies value inputs := by
  induction inputs generalizing selected with
  | nil => simp [SignedSatisfies]
  | cons input rest ih =>
      obtain ⟨residue, residueMember, tailMember⟩ := List.mem_flatMap.mp member
      obtain ⟨tail, included, rfl⟩ := List.mem_map.mp tailMember
      have tailCorrect := ih tail included
        (fun test found => satisfies test (by simp [found]))
      intro test found
      rcases List.mem_cons.mp found with same | later
      · subst test
        have correct := satisfies (residue, input.2) (by simp)
        rcases (mem_sign_options _ _ _).mp residueMember with positive | negative
        · exact Or.inl (by simpa only [positive, Int.ModEq, Int.emod_emod] using correct)
        · exact Or.inr (by simpa only [negative, Int.ModEq, Int.emod_emod] using correct)
      · exact tailCorrect test later

def solve (inputs : List Congruence) : List State := (enumerate inputs).filterMap run

theorem signed_solution_represented (value : Int) (inputs : List Congruence)
    (nonempty : inputs ≠ []) (positive : PositiveModuli inputs)
    (satisfies : SignedSatisfies value inputs) :
    ∃ state ∈ solve inputs, Canonical state ∧ value ≡ state.1 [ZMOD (state.2 : Int)] := by
  obtain ⟨selected, member, correct⟩ := enumeration_covers value inputs satisfies
  have selectedPositive := enumerated_moduli_positive inputs selected positive member
  have selectedNonempty : selected ≠ [] := by
    intro empty
    cases inputs with
    | nil => exact nonempty rfl
    | cons input rest =>
        obtain ⟨residue, _, restMember⟩ := List.mem_flatMap.mp member
        obtain ⟨tail, _, same⟩ := List.mem_map.mp restMember
        simp [empty] at same
  have computed := run_recovers_actual value selected selectedNonempty
    (fun test found => ⟨selectedPositive test found, correct test found⟩)
  let period := periodFrom selected 1
  refine ⟨(value % (period : Int), period), ?_, ?_, ?_⟩
  · exact List.mem_filterMap.mpr ⟨selected, member, computed⟩
  · exact canonical_remainder value period (period_positive selected 1 (by decide) selectedPositive)
  · exact (Int.mod_modEq value _).symm

theorem returned_signed_solution (inputs : List Congruence) (state : State)
    (positive : PositiveModuli inputs) (member : state ∈ solve inputs) :
    Canonical state ∧ SignedSatisfies state.1 inputs := by
  obtain ⟨selected, included, computed⟩ := List.mem_filterMap.mp member
  have result := run_sound selected state.1 state.2
    (enumerated_moduli_positive inputs selected positive included) computed
  exact ⟨result.2.2.1, enumeration_sound state.1 inputs selected included result.2.2.2⟩

theorem signed_solution_set (value : Int) (inputs : List Congruence)
    (nonempty : inputs ≠ []) (positive : PositiveModuli inputs) :
    SignedSatisfies value inputs ↔
      ∃ state ∈ solve inputs, value ≡ state.1 [ZMOD (state.2 : Int)] := by
  constructor
  · intro satisfies
    obtain ⟨state, member, _, congruent⟩ := signed_solution_represented
      value inputs nonempty positive satisfies
    exact ⟨state, member, congruent⟩
  · rintro ⟨state, member, congruent⟩
    obtain ⟨selected, included, computed⟩ := List.mem_filterMap.mp member
    have satisfies := (solution_set selected state.1 value state.2
      (enumerated_moduli_positive inputs selected positive included) computed).mpr congruent
    exact enumeration_sound value inputs selected included satisfies

theorem signed_solution_count_le (inputs : List Congruence) :
    (solve inputs).length ≤ 2 ^ inputs.length := by
  exact (List.length_filterMap_le run (enumerate inputs)).trans (enumerate_length_le inputs)

end Cryptopals.SignedCongruenceEnumeration
