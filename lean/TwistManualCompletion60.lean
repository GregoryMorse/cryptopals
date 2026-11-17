import TwistCompletion60
import ConfiguredSearchCounts

set_option autoImplicit false
set_option Elab.async false

namespace Cryptopals.TwistManualCompletion60
open FiniteResidueGroupCompletion BoundedResidueCompletion

variable {G A : Type} [AddCommGroup G] [DecidableEq G] [DecidableEq A]

/-- Both source-shaped alternatives use manual square root, doubling table
capacity, first-insert open addressing and bounded linear probing. -/
def table (split : Bool) (hash : G → Nat) (base target : G) (upper : Nat) : Option Nat :=
  if split then ConfiguredGroupSearch.csharp (fun value => hash value.toAdd)
    (Multiplicative.ofAdd base) (Multiplicative.ofAdd target) upper
  else ConfiguredGroupSearch.python (fun value => hash value.toAdd)
    (Multiplicative.ofAdd base) (Multiplicative.ofAdd target) upper

theorem table_reference (split : Bool) (hash : G → Nat) (base target : G) (upper : Nat) :
    table split hash base target upper = ExecutableBoundedLog.boundedAdditiveLog base target upper := by
  cases split
  · exact ConfiguredGroupSearch.python_reference _ _ _ _
  · exact ConfiguredGroupSearch.csharp_reference _ _ _ _

def tableCount (split : Bool) (hash : G → Nat) (base target : G) (upper : Nat) : BoundedWalkCounts.Count :=
  if split then ConfiguredSearchCounts.splitCount (fun value => hash value.toAdd)
    (Multiplicative.ofAdd base) (Multiplicative.ofAdd target) upper
  else ConfiguredSearchCounts.arrayCount (fun value => hash value.toAdd)
    (Multiplicative.ofAdd base) (Multiplicative.ofAdd target) upper

theorem table_count_result (split : Bool) (hash : G → Nat) (base target : G) (upper : Nat) :
    (tableCount split hash base target upper).answer = table split hash base target upper := by
  cases split
  · exact ConfiguredSearchCounts.array_result _ _ _ _
  · exact ConfiguredSearchCounts.split_result _ _ _ _

theorem table_probe_bound (split : Bool) (hash : G → Nat) (base target : G) (upper : Nat) :
    (tableCount split hash base target upper).probes < 8 * (Nat.sqrt upper + 1)^2 := by
  cases split
  · exact (ConfiguredSearchCounts.array_probe_bound _ _ _ _).trans_lt (ConfiguredSearchCounts.source_worst_case upper)
  · exact (ConfiguredSearchCounts.split_probe_bound _ _ _ _).trans_lt (ConfiguredSearchCounts.source_worst_case upper)

def fallback (split : Bool) (hash : G → Nat) (params : Parameters G A) (point : G) (residue : Nat) : Option Nat :=
  (table split hash (params.modulus • params.base) (point - residue • params.base)
    (upper params.limit params.modulus residue)).bind fun quotient =>
      release params (assemble params.modulus residue quotient)

theorem fallback_reference (split : Bool) (hash : G → Nat) (params : Parameters G A) (point : G) (residue : Nat) :
    fallback split hash params point residue = FiniteResidueGroupCompletion.fallback params point residue := by
  rw [fallback, table_reference]
  rfl

def attempt (split : Bool) (hash : G → Nat) (params : Parameters G A) (point : G) (residue : Nat)
    (proposal : Option Nat) : Option Nat :=
  let target := point - residue • params.base
  if target = 0 then release params residue else
    if target = params.modulus • params.base ∧ verifies params (residue + params.modulus) = true then
      some (residue + params.modulus)
    else (proposed params residue proposal).or (fallback split hash params point residue)

theorem attempt_reference (split : Bool) (hash : G → Nat) (params : Parameters G A) (point : G) (residue : Nat)
    (proposal : Option Nat) :
    attempt split hash params point residue proposal = FiniteResidueGroupCompletion.attempt params point residue proposal := by
  simp only [attempt, FiniteResidueGroupCompletion.attempt, fallback_reference]

def search (split : Bool) (hash : G → Nat) (params : Parameters G A) (points : List G) (residues : List Nat)
    (proposals : G → Nat → Option Nat) : Option Nat × Nat :=
  BoundedSearchBudget.firstSomeCount
    (fun pair => attempt split hash params pair.1 pair.2 (proposals pair.1 pair.2)) (pairs points residues)

theorem search_reference (split : Bool) (hash : G → Nat) (params : Parameters G A) (points : List G) (residues : List Nat)
    (proposals : G → Nat → Option Nat) :
    search split hash params points residues proposals = FiniteResidueGroupCompletion.search params points residues proposals := by
  unfold search FiniteResidueGroupCompletion.search
  simp only [attempt_reference]

open TwistParameters60

noncomputable def finish (split : Bool) (hash : TwistCompletion60.CPoint → Nat) (stride publicCoordinate : Nat)
    (residues : List Nat) (parity : Option Nat) (proposals : TwistCompletion60.CPoint → Nat → Option Nat) : Option Nat := by
  classical
  exact parity.bind fun bit =>
    match TwistCompletion60.publicInput publicCoordinate with
    | none => if bit = 0 then some 0 else none
    | some input =>
        let params := CanonicalResidueCompletion.parameters field (-95051) 11279326
          ConcreteCanonicalResidueCompletion.base baseOrder stride input
        let points := CanonicalPointSigns.points field (-95051) 11279326 input
        (search split hash params points residues proposals).1.bind fun candidate =>
          CrossOrderSignSeparation.select baseOrder candidate bit

theorem finish_reference (split : Bool) (hash : TwistCompletion60.CPoint → Nat) (stride publicCoordinate : Nat)
    (residues : List Nat) (parity : Option Nat) (proposals : TwistCompletion60.CPoint → Nat → Option Nat) :
    finish split hash stride publicCoordinate residues parity proposals =
      parity.bind (fun bit => (CompleteSignParity.finishPublic field (-95051) 11279326
        ConcreteCanonicalResidueCompletion.base baseOrder stride (TwistCompletion60.publicInput publicCoordinate)
        residues proposals bit).1) := by
  classical
  cases parity with
  | none => rfl
  | some bit =>
      cases inputEq : TwistCompletion60.publicInput publicCoordinate with
      | none => simp only [finish, inputEq, Option.bind_some, CompleteSignParity.finishPublic]
      | some input =>
          simp only [finish, inputEq, Option.bind_some, CompleteSignParity.finishPublic,
            CompleteSignParity.finish, CanonicalResidueCompletion.complete]
          exact congrArg (fun report : Option Nat × Nat => report.1.bind
            (fun candidate => CrossOrderSignSeparation.select baseOrder candidate bit))
            (search_reference split hash _ _ residues proposals)

end Cryptopals.TwistManualCompletion60
