import BoundedResidueCompletion

set_option autoImplicit false

/-! A computed finite two-lift/residue completion. An optional bounded
proposal is checked before the deterministic bounded-group fallback. Every
return is verified against the mathematical public observation. No oracle,
tag distribution or probability of optimizer success is assumed. -/
namespace Cryptopals.FiniteResidueGroupCompletion

open Cryptopals.BoundedResidueCompletion
open Cryptopals.ExecutableBoundedLog

structure Parameters (G A : Type*) where
  base : G
  limit : Nat
  modulus : Nat
  observe : G → A
  publicValue : A

variable {G A : Type*} [AddCommGroup G] [DecidableEq G] [DecidableEq A]

def verifies (params : Parameters G A) (candidate : Nat) : Bool :=
  decide (params.observe (candidate • params.base) = params.publicValue)

def release (params : Parameters G A) (candidate : Nat) : Option Nat :=
  if verifies params candidate then some candidate else none

def fallback (params : Parameters G A) (point : G) (residue : Nat) : Option Nat :=
  (boundedAdditiveLog (params.modulus • params.base) (point - residue • params.base)
    (upper params.limit params.modulus residue)).bind fun quotient =>
      release params (assemble params.modulus residue quotient)

def proposed (params : Parameters G A) (residue : Nat) (proposal : Option Nat) : Option Nat :=
  proposal.bind fun quotient =>
    if quotient ≤ upper params.limit params.modulus residue then
      release params (assemble params.modulus residue quotient) else none

def attempt (params : Parameters G A) (point : G) (residue : Nat) (proposal : Option Nat) : Option Nat :=
  let target := point - residue • params.base
  if target = 0 then release params residue else
    if target = params.modulus • params.base ∧ verifies params (residue + params.modulus) = true then
      some (residue + params.modulus)
    else (proposed params residue proposal).or (fallback params point residue)

def pairs (points : List G) (residues : List Nat) : List (G × Nat) :=
  points.flatMap fun point => residues.map (fun residue => (point, residue))

def search (params : Parameters G A) (points : List G) (residues : List Nat)
    (proposals : G → Nat → Option Nat) : Option Nat × Nat :=
  BoundedSearchBudget.firstSomeCount
    (fun pair => attempt params pair.1 pair.2 (proposals pair.1 pair.2)) (pairs points residues)

omit [DecidableEq G] in
theorem verifies_iff (params : Parameters G A) (candidate : Nat) :
    verifies params candidate = true ↔ params.observe (candidate • params.base) = params.publicValue := by
  simp only [verifies, decide_eq_true_eq]

omit [DecidableEq G] in
theorem release_some_iff (params : Parameters G A) (input candidate : Nat) :
    release params input = some candidate ↔ input = candidate ∧ verifies params input = true := by
  unfold release
  split <;> simp_all

theorem fallback_sound (params : Parameters G A) (point : G) (residue candidate : Nat)
    (positive : 0 < params.modulus) (residueWithin : residue < params.limit)
    (found : fallback params point residue = some candidate) :
    candidate < params.limit ∧ verifies params candidate = true ∧ candidate • params.base = point := by
  obtain ⟨quotient, logFound, released⟩ := Option.bind_eq_some_iff.1 found
  obtain ⟨rfl, verified⟩ := (release_some_iff params _ candidate).1 released
  obtain ⟨bounded, equation⟩ := bounded_additive_log_sound _ _ _ quotient logFound
  exact ⟨(quotient_interval _ _ _ _ positive residueWithin).1 bounded, verified,
    (assembled_target_iff params.base point _ _ _).1 equation⟩

omit [DecidableEq G] in
theorem proposed_sound (params : Parameters G A) (residue candidate : Nat) (proposal : Option Nat)
    (positive : 0 < params.modulus) (residueWithin : residue < params.limit)
    (found : proposed params residue proposal = some candidate) :
    candidate < params.limit ∧ verifies params candidate = true := by
  obtain ⟨quotient, _, returned⟩ := Option.bind_eq_some_iff.1 found
  split at returned
  next bounded =>
    obtain ⟨rfl, verified⟩ := (release_some_iff params _ candidate).1 returned
    exact ⟨(quotient_interval _ _ _ _ positive residueWithin).1 bounded, verified⟩
  next => cases returned

omit [DecidableEq G] in
theorem proposed_existing_guard (params : Parameters G A) (residue : Nat) (proposal : Option Nat)
    (bounded : ∀ quotient, proposal = some quotient → quotient ≤ upper params.limit params.modulus residue) :
    proposed params residue proposal = proposal.bind (fun quotient => release params (assemble params.modulus residue quotient)) := by
  cases found : proposal with
  | none => rfl
  | some quotient => simp only [proposed, Option.bind_some, ite_eq_left (bounded quotient found)]

theorem fallback_complete (params : Parameters G A) (point : G) (residue quotient : Nat)
    (bounded : quotient ≤ upper params.limit params.modulus residue)
    (target : quotient • (params.modulus • params.base) = point - residue • params.base)
    (observed : params.observe point = params.publicValue) :
    ∃ candidate, fallback params point residue = some candidate := by
  obtain ⟨chosen, found, _, equation⟩ := bounded_additive_log_complete
    (params.modulus • params.base) (point - residue • params.base) quotient
    (upper params.limit params.modulus residue) bounded target.symm
  have same := (assembled_target_iff params.base point _ _ _).1 equation
  have verified : verifies params (assemble params.modulus residue chosen) = true := by
    rw [verifies_iff, same]
    exact observed
  refine ⟨assemble params.modulus residue chosen, ?_⟩
  simp only [fallback, found, Option.bind_some, release, verified, ↓reduceIte]

theorem attempt_sound (params : Parameters G A) (point : G) (residue candidate : Nat) (proposal : Option Nat)
    (positive : 0 < params.modulus) (canonical : residue < params.modulus)
    (safeStride : 2 * params.modulus ≤ params.limit)
    (found : attempt params point residue proposal = some candidate) :
    candidate < params.limit ∧ verifies params candidate = true := by
  have residueWithin : residue < params.limit := by omega
  unfold attempt at found
  dsimp only at found
  split at found
  next =>
    obtain ⟨rfl, verified⟩ := (release_some_iff params _ candidate).1 found
    exact ⟨residueWithin, verified⟩
  next =>
    split at found
    next one =>
      cases found
      exact ⟨one_shortcut_bound _ _ _ safeStride canonical, one.2⟩
    next =>
      cases proposedFound : proposed params residue proposal with
      | none =>
          have returned : fallback params point residue = some candidate := by
            simpa only [proposedFound, Option.none_or] using found
          have sound := fallback_sound params point residue candidate positive residueWithin returned
          exact ⟨sound.1, sound.2.1⟩
      | some selected =>
          have same : selected = candidate := Option.some.inj (by
            simpa only [proposedFound, Option.some_or] using found)
          subst candidate
          exact proposed_sound params residue selected proposal positive residueWithin proposedFound

theorem attempt_complete (params : Parameters G A) (value : Nat) (proposal : Option Nat)
    (positive : 0 < params.modulus) (within : value < params.limit)
    (observed : params.observe (value • params.base) = params.publicValue) :
    ∃ candidate, attempt params (value • params.base) (value % params.modulus) proposal = some candidate := by
  let residue := value % params.modulus
  have split := target_quotient params.base params.limit params.modulus value positive within
  unfold attempt
  dsimp only
  split
  next zero =>
    have same : residue • params.base = value • params.base := (sub_eq_zero.1 zero).symm
    have verified : verifies params residue = true := by rw [verifies_iff, same]; exact observed
    refine ⟨residue, ?_⟩
    change release params residue = some residue
    exact (release_some_iff params residue residue).2 ⟨rfl, verified⟩
  next =>
    split
    next one => exact ⟨residue + params.modulus, rfl⟩
    next =>
      obtain ⟨answer, found⟩ := fallback_complete params (value • params.base) residue (value / params.modulus)
        split.1 split.2.symm observed
      cases proposedFound : proposed params residue proposal with
      | none =>
          refine ⟨answer, ?_⟩
          change fallback params (value • params.base) residue = some answer
          exact found
      | some selected => exact ⟨selected, rfl⟩

omit [AddCommGroup G] [DecidableEq G] in
theorem pairs_mem (points : List G) (residues : List Nat) (point : G) (residue : Nat) :
    (point, residue) ∈ pairs points residues ↔ point ∈ points ∧ residue ∈ residues := by
  simp [pairs]

omit [AddCommGroup G] [DecidableEq G] in
theorem pairs_length (points : List G) (residues : List Nat) :
    (pairs points residues).length = points.length * residues.length := by
  simp [pairs, List.length_flatMap, List.sum_replicate]

theorem search_result (params : Parameters G A) (points : List G) (residues : List Nat)
    (proposals : G → Nat → Option Nat) :
    (search params points residues proposals).1 =
      (pairs points residues).findSome? (fun pair => attempt params pair.1 pair.2 (proposals pair.1 pair.2)) :=
  BoundedSearchBudget.first_some_result _ _

theorem search_count_le (params : Parameters G A) (points : List G) (residues : List Nat)
    (proposals : G → Nat → Option Nat) :
    (search params points residues proposals).2 ≤ points.length * residues.length := by
  exact (BoundedSearchBudget.first_some_count_le _ _).trans_eq (pairs_length points residues)

theorem search_sound (params : Parameters G A) (points : List G) (residues : List Nat)
    (proposals : G → Nat → Option Nat) (candidate : Nat)
    (positive : 0 < params.modulus) (canonical : ∀ residue ∈ residues, residue < params.modulus)
    (safeStride : 2 * params.modulus ≤ params.limit)
    (found : (search params points residues proposals).1 = some candidate) :
    candidate < params.limit ∧ params.observe (candidate • params.base) = params.publicValue := by
  rw [search_result] at found
  obtain ⟨⟨point, residue⟩, member, returned⟩ := List.exists_of_findSome?_eq_some found
  have included := (pairs_mem points residues point residue).1 member
  obtain ⟨bounded, verified⟩ := attempt_sound params point residue candidate _ positive
    (canonical residue included.2) safeStride returned
  exact ⟨bounded, (verifies_iff params candidate).1 verified⟩

theorem search_complete (params : Parameters G A) (points : List G) (residues : List Nat)
    (proposals : G → Nat → Option Nat) (value : Nat)
    (positive : 0 < params.modulus) (within : value < params.limit)
    (lifted : value • params.base ∈ points) (represented : value % params.modulus ∈ residues)
    (observed : params.observe (value • params.base) = params.publicValue) :
    ∃ candidate, (search params points residues proposals).1 = some candidate := by
  obtain ⟨answer, returned⟩ := attempt_complete params value
    (proposals (value • params.base) (value % params.modulus)) positive within observed
  have existsSome : ((search params points residues proposals).1).isSome := by
    rw [search_result]
    apply List.findSome?_isSome_iff.2
    exact ⟨(value • params.base, value % params.modulus),
      (pairs_mem points residues _ _).2 ⟨lifted, represented⟩, by simp only [returned, Option.isSome_some]⟩
  cases found : (search params points residues proposals).1 with
  | none => simp only [found, Option.isSome_none, Bool.false_eq_true] at existsSome
  | some candidate => exact ⟨candidate, rfl⟩

theorem failed_search_count (params : Parameters G A) (points : List G) (residues : List Nat)
    (proposals : G → Nat → Option Nat) (absent : (search params points residues proposals).1 = none) :
    (search params points residues proposals).2 = points.length * residues.length := by
  exact (BoundedSearchBudget.failed_scan_counts_all _ _ absent).trans (pairs_length points residues)

end Cryptopals.FiniteResidueGroupCompletion
