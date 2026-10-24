import PolynomialEvenCoefficients63
import StableMultiplicitySort63
import YunSeparation63

set_option autoImplicit false
set_option maxRecDepth 10000

/-! Actual indexed square-root recursion, multiplicity doubling and stable
sorting. Inputs are normalized monic coefficient lists; every invariant of
the smaller recursive input is derived from the computed terminal remainder. -/
namespace Cryptopals.SquareFreeSource63

open Polynomial GF128WordPolynomial GF128WordDivision GF128WordSquareFree
open PolynomialWordCanonical PolynomialEvenCoefficients63

abbrev Word := GF128Bit.Word
abbrev Field := GF128Rabin.GCMField
abbrev Entry := YunSource63.Entry

structure Input where
  value : List Word
  nonempty : trimWords value ≠ []
  canonical : trimWords value = value
  monic : (denote value).Monic

def extraction (input : Input) : YunSource63.Result :=
  YunSource63.loop (YunSource63.initial input.value input.nonempty input.monic)

def remaining (input : Input) : List Word := (extraction input).finalState.algebra.repeated

theorem remaining_eq (input : Input) : remaining input = (yunLoop (yunInitial input.value input.nonempty)).2.repeated :=
  congrArg YunState.repeated (YunSource63.loop_eq _).2

theorem extraction_entries_eq (input : Input) : (extraction input).entries = (yunLoop (yunInitial input.value input.nonempty)).1 :=
  (YunSource63.loop_eq _).1

theorem extraction_reconstruction (input : Input) :
    yunProduct (extraction input).entries * denote (remaining input) = denote input.value :=
  YunSource63.initial_reconstruction input.value input.nonempty input.monic

theorem remaining_check (input : Input) : oddCheck (remaining input) = true := terminal_check_passes _

theorem remaining_root_square (input : Input) : denote (indexedRoot (remaining input)) ^ 2 = denote (remaining input) :=
  indexed_root_square _ (remaining_check input)

def rootInput (input : Input) : Input where
  value := indexedRoot (remaining input)
  nonempty := by
    rw [indexed_root_exact, trimWords_idempotent]
    exact squareRootWords_trim_nonempty _ (extraction input).finalState.algebra.repeatedNonempty
      ((odd_check_exact _).mp (remaining_check input))
  canonical := indexed_root_canonical _
  monic := by
    rw [indexed_root_exact, denote_trimWords]
    exact squareRootWords_monic _ ((odd_check_exact _).mp (remaining_check input)) (extraction input).finalState.repeatedMonic

theorem root_strict (input : Input) (nonunit : remaining input ≠ [1]) : (rootInput input).value.length < input.value.length := by
  have smaller := yunInitial_squareRoot_length_strict input.value input.nonempty input.monic
    (by simpa only [remaining_eq] using nonunit)
    (by simpa only [remaining_eq] using (odd_check_exact _).mp (remaining_check input))
  simpa only [rootInput, indexed_root_exact, remaining_eq, input.canonical] using smaller

theorem root_degree_strict (input : Input) (nonunit : remaining input ≠ [1]) :
    (denote (rootInput input).value).natDegree < (denote input.value).natDegree := by
  have smaller := root_strict input nonunit
  have left := canonical_length_eq_degree_add_one (rootInput input).value (rootInput input).nonempty
  have right := canonical_length_eq_degree_add_one input.value input.nonempty
  simp only [(rootInput input).canonical, input.canonical] at left right
  omega

theorem root_degree_bound (input : Input) : 2 * (denote (rootInput input).value).natDegree ≤ (denote input.value).natDegree := by
  have square := remaining_root_square input
  have degree := congrArg Polynomial.natDegree square
  rw [Polynomial.natDegree_pow] at degree
  have divides : denote (remaining input) ∣ denote input.value :=
    ⟨yunProduct (extraction input).entries, by rw [← extraction_reconstruction input]; ring⟩
  have bound := Polynomial.natDegree_le_of_dvd divides input.monic.ne_zero
  change 2 * (denote (indexedRoot (remaining input))).natDegree ≤ _
  omega

def double (entries : List Entry) : List Entry := entries.map fun entry => (entry.1, 2 * entry.2)

structure Result where
  entries : List Entry
  roots : Nat
  rounds : Nat

def run (input : Input) : Result :=
  let current := extraction input
  if remaining input = [1] then
    ⟨StableMultiplicitySort63.sort current.entries, 0, current.rounds⟩
  else if accepted : oddCheck (remaining input) = true then
    let deeper := run (rootInput input)
    ⟨StableMultiplicitySort63.sort (current.entries ++ double deeper.entries),
      deeper.roots + 1, current.rounds + deeper.rounds⟩
  else False.elim (accepted (remaining_check input))
  termination_by input.value.length
  decreasing_by exact root_strict input (by assumption)

theorem run_product (input : Input) : yunProduct (run input).entries = denote input.value := by
  rw [run]
  simp only [remaining_check, dite_true]
  split
  · rename_i unit
    rw [StableMultiplicitySort63.sort_product]
    have identity := extraction_reconstruction input
    rw [unit, denote_one, mul_one] at identity
    exact identity
  · rw [StableMultiplicitySort63.sort_product, yunProduct_append, double, yunProduct_double, run_product (rootInput input)]
    change yunProduct (extraction input).entries * denote (indexedRoot (remaining input)) ^ 2 = _
    rw [remaining_root_square]
    exact extraction_reconstruction input
  termination_by input.value.length
  decreasing_by apply root_strict; assumption

def Good (entry : Entry) : Prop :=
  (denote entry.1).Monic ∧ trimWords entry.1 = entry.1 ∧ Squarefree (denote entry.1) ∧
    0 < (denote entry.1).natDegree ∧ 0 < entry.2

theorem extraction_good (input : Input) : ∀ entry ∈ (extraction input).entries, Good entry := by
  intro entry member
  rw [extraction_entries_eq] at member
  have valid := yunInitial_valid_layers input.value input.nonempty input.monic entry member
  exact ⟨valid.1, yunLoop_layers_canonical _ entry member,
    yunInitial_layers_squarefree input.value input.nonempty entry member, valid.2.1, valid.2.2⟩

theorem run_good (input : Input) : ∀ entry ∈ (run input).entries, Good entry := by
  rw [run]
  simp only [remaining_check, dite_true]
  split
  · intro entry member
    exact extraction_good input entry ((StableMultiplicitySort63.sort_mem _ _).mp member)
  · intro entry member
    have original := (StableMultiplicitySort63.sort_mem entry _).mp member
    rcases List.mem_append.mp original with current | later
    · exact extraction_good input entry current
    · obtain ⟨source, sourceMember, same⟩ := List.mem_map.mp later
      subst entry
      have good := run_good (rootInput input) source sourceMember
      have positive := good.2.2.2.2
      exact ⟨good.1, good.2.1, good.2.2.1, good.2.2.2.1, by dsimp; omega⟩
  termination_by input.value.length
  decreasing_by apply root_strict; assumption

theorem run_ordered (input : Input) : StableMultiplicitySort63.Ordered (run input).entries := by
  rw [run]
  simp only [remaining_check, dite_true]
  split <;> exact StableMultiplicitySort63.sort_ordered _

theorem run_round_bound (input : Input) : (run input).rounds ≤ 2 * (denote input.value).natDegree := by
  rw [run]
  simp only [remaining_check, dite_true]
  split
  · have bound := YunSource63.initial_round_bound input.value input.nonempty input.monic
    change (extraction input).rounds ≤ _ at bound
    change (extraction input).rounds ≤ _
    omega
  · have current := YunSource63.initial_round_bound input.value input.nonempty input.monic
    have deeper := run_round_bound (rootInput input)
    have half := root_degree_bound input
    change (extraction input).rounds + (run (rootInput input)).rounds ≤ _
    change (extraction input).rounds ≤ _ at current
    omega
  termination_by input.value.length
  decreasing_by apply root_strict; assumption

theorem entry_divides_product (entries : List Entry) (entry : Entry) (member : entry ∈ entries) (positive : 0 < entry.2) :
    denote entry.1 ∣ yunProduct entries := by
  induction entries with
  | nil => cases member
  | cons head rest ih =>
    rcases List.mem_cons.mp member with same | later
    · subst entry
      exact (dvd_pow_self _ (Nat.ne_of_gt positive)).trans (dvd_mul_right _ _)
    · exact (ih later).trans (dvd_mul_left _ _)

theorem run_entry_divides (input : Input) (entry : Entry) (member : entry ∈ (run input).entries) :
    denote entry.1 ∣ denote input.value := by
  rw [← run_product input]
  exact entry_divides_product _ entry member (run_good input entry member).2.2.2.2

theorem root_divides_remaining (input : Input) : denote (rootInput input).value ∣ denote (remaining input) := by
  refine ⟨denote (rootInput input).value, ?_⟩
  exact (remaining_root_square input).symm.trans (pow_two _)

theorem run_pairwise_coprime (input : Input) :
    (run input).entries.Pairwise (fun left right => IsCoprime (denote left.1) (denote right.1)) := by
  rw [run]
  simp only [remaining_check, dite_true]
  split
  · exact (StableMultiplicitySort63.sort_perm _).symm.pairwise
      (YunSeparation63.loop_pairwise_coprime _) (fun relation => relation.symm)
  · have deeper := run_pairwise_coprime (rootInput input)
    apply (StableMultiplicitySort63.sort_perm _).symm.pairwise _ (fun relation => relation.symm)
    apply List.pairwise_append.mpr
    refine ⟨YunSeparation63.loop_pairwise_coprime _, ?_, ?_⟩
    · simpa only [double, List.pairwise_map] using deeper
    · intro current currentMember later laterMember
      obtain ⟨source, sourceMember, same⟩ := List.mem_map.mp laterMember
      subst later
      have coprime := YunSeparation63.loop_layers_coprime_terminal _ current currentMember
      have withRoot := coprime.of_isCoprime_of_dvd_right (root_divides_remaining input)
      exact withRoot.of_isCoprime_of_dvd_right (run_entry_divides (rootInput input) source sourceMember)
  termination_by input.value.length
  decreasing_by apply root_strict; assumption

theorem remaining_degree_le (input : Input) : (denote (remaining input)).natDegree ≤ (denote input.value).natDegree := by
  apply Polynomial.natDegree_le_of_dvd _ input.monic.ne_zero
  exact ⟨yunProduct (extraction input).entries, by rw [← extraction_reconstruction input]; ring⟩

theorem remaining_unit_of_degree_zero (input : Input) (zero : (denote input.value).natDegree = 0) : remaining input = [1] := by
  have bound := remaining_degree_le input
  have degreeZero : (denote (remaining input)).natDegree = 0 := by omega
  apply (canonical_one_iff _ (extraction input).finalState.repeatedCanonical).mpr
  exact (extraction input).finalState.repeatedMonic.natDegree_eq_zero.mp degreeZero

theorem run_root_bit_bound (bits : Nat) (input : Input) (bound : (denote input.value).natDegree < 2 ^ bits) :
    (run input).roots ≤ bits := by
  induction bits generalizing input with
  | zero =>
    have degreeZero : (denote input.value).natDegree = 0 := by simpa only [pow_zero, Nat.lt_one_iff] using bound
    have unit := remaining_unit_of_degree_zero input degreeZero
    rw [run]
    simp only [unit, ite_true, le_refl]
  | succ bits ih =>
    rw [run]
    simp only [remaining_check, dite_true]
    split
    · exact Nat.zero_le _
    · have half := root_degree_bound input
      have smaller : (denote (rootInput input).value).natDegree < 2 ^ bits := by rw [pow_succ] at bound; omega
      have depth := ih (rootInput input) smaller
      dsimp only []
      omega

theorem run_root_degree_bound (input : Input) : (run input).roots ≤ (denote input.value).natDegree := by
  rw [run]
  simp only [remaining_check, dite_true]
  split
  · exact Nat.zero_le _
  · rename_i nonunit
    have next := run_root_degree_bound (rootInput input)
    have smaller := root_degree_strict input nonunit
    dsimp only []
    omega
  termination_by input.value.length
  decreasing_by apply root_strict; assumption

end Cryptopals.SquareFreeSource63
