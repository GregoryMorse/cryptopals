import SEAIntegerSetWork
import SEACrtCombinationWork

set_option autoImplicit false
set_option Elab.async false

/-! The source's short-circuit raw restriction assertion. Residues are
normalized once per visited observation; candidate arrays are compared
literally. Canonical arrays are a separately derived collector invariant. -/
namespace Cryptopals.SEAMatchRestrictionWork

open SEAControllerFallback SEAFieldScalarWork SchoofCrtStepWork

structure Report where
  accepted : Bool
  work : Nat

def row (csharp : Bool) (value : Int) (item : Observation) : Report :=
  let residue := normalize csharp item.ell.toNat value
  let checked := SEAIntegerSetWork.member residue item.candidates
  ⟨checked.found, normalizeCost csharp item.ell.toNat value + checked.work + 4⟩

def Checks (value : Int) : List Observation → Prop
  | [] => True
  | item :: rest => value % item.ell ∈ item.candidates ∧ Checks value rest

def Canonical (observations : List Observation) : Prop :=
  ∀ item ∈ observations, ∀ candidate ∈ item.candidates, 0 ≤ candidate ∧ candidate < item.ell

def scan (csharp : Bool) (value : Int) : List Observation → Report
  | [] => ⟨true, 1⟩
  | item :: rest =>
      let first := row csharp value item
      if first.accepted then
        let later := scan csharp value rest
        ⟨later.accepted, first.work + later.work + 3⟩
      else ⟨false, first.work + 2⟩

def rowBits (item : Observation) : Nat := item.ell.toNat.size + SEACrtCombinationWork.candidateBits item.candidates + 2
def rowBudget (inputBits : Nat) (item : Observation) : Nat :=
  normalizeBudget item.ell.toNat inputBits + SEAIntegerSetWork.memberBudget (rowBits item) item.candidates.length + 4

def budget (inputBits : Nat) : List Observation → Nat
  | [] => 1
  | item :: rest => rowBudget inputBits item + budget inputBits rest + 3

theorem row_accepted (csharp : Bool) (value : Int) (item : Observation) (positive : 0 < item.ell) :
    (row csharp value item).accepted = true ↔ value % item.ell ∈ item.candidates := by
  change (SEAIntegerSetWork.member (normalize csharp item.ell.toNat value) item.candidates).found = true ↔ _
  rw [SEAIntegerSetWork.member_found, normalize_exact csharp item.ell.toNat (by omega), Int.toNat_of_nonneg (by omega : 0 ≤ item.ell)]

theorem scan_accepted (csharp : Bool) (value : Int) (observations : List Observation)
    (positive : ∀ item ∈ observations, 0 < item.ell) : (scan csharp value observations).accepted = true ↔ Checks value observations := by
  induction observations with
  | nil => simp [scan, Checks]
  | cons item rest ih =>
      have first := row_accepted csharp value item (positive item List.mem_cons_self)
      have later := ih (fun item member => positive item (List.mem_cons_of_mem _ member))
      by_cases passes : value % item.ell ∈ item.candidates
      · have accepted := first.mpr passes
        simp only [scan, accepted, ite_true, Checks, passes, true_and]
        exact later
      · have rejected : (row csharp value item).accepted = false :=
          Bool.eq_false_iff.mpr (fun accepted => passes (first.mp accepted))
        simp only [scan, rejected, Bool.false_eq_true, ite_false, Checks, passes, false_and]

theorem checks_all (value : Int) (observations : List Observation) :
    Checks value observations ↔ ∀ item ∈ observations, value % item.ell ∈ item.candidates := by
  induction observations with
  | nil => simp [Checks]
  | cons item rest ih => simp only [Checks, ih, List.forall_mem_cons]

theorem checks_from_retains (value : Int) (observations : List Observation) (canonical : Canonical observations)
    (retained : ∀ item ∈ observations, Retains value item) : Checks value observations := by
  rw [checks_all]
  intro item member
  obtain ⟨candidate, candidateMember, same⟩ := List.mem_map.mp (retained item member).2
  have reduced := Int.emod_eq_of_lt (canonical item member candidate candidateMember).1
    (canonical item member candidate candidateMember).2
  rw [reduced] at same
  exact same ▸ candidateMember

theorem row_complete_cost (csharp : Bool) (value : Int) (item : Observation) (inputBits : Nat)
    (positive : 0 < item.ell) (valueBits : value.natAbs.size ≤ inputBits) :
    (row csharp value item).work ≤ rowBudget inputBits item := by
  have normalized := normalize_complete_cost csharp item.ell.toNat inputBits (by omega) value valueBits
  have canonical := normalize_canonical csharp item.ell.toNat (by omega) value
  have bits := canonical_bits _ item.ell.toNat (rowBits item) canonical (by unfold rowBits; omega)
  have membership := SEAIntegerSetWork.member_complete_cost (normalize csharp item.ell.toNat value) item.candidates
    (rowBits item) bits (fun candidate member =>
      (SEACrtCombinationWork.candidate_bits item.candidates candidate member).trans (by unfold rowBits; omega))
  dsimp only [row, rowBudget]
  omega

theorem complete_cost (csharp : Bool) (value : Int) (observations : List Observation) (inputBits : Nat)
    (positive : ∀ item ∈ observations, 0 < item.ell) (valueBits : value.natAbs.size ≤ inputBits) :
    (scan csharp value observations).work ≤ budget inputBits observations := by
  induction observations with
  | nil => exact Nat.le_refl _
  | cons item rest ih =>
      have first := row_complete_cost csharp value item inputBits (positive item List.mem_cons_self) valueBits
      have later := ih (fun item member => positive item (List.mem_cons_of_mem _ member))
      rw [scan]
      dsimp only
      split <;> dsimp only [budget] <;> omega

theorem host_agreement (value : Int) (observations : List Observation) (positive : ∀ item ∈ observations, 0 < item.ell) :
    (scan false value observations).accepted = (scan true value observations).accepted := by
  apply Bool.eq_iff_iff.mpr
  rw [scan_accepted false value observations positive, scan_accepted true value observations positive]

end Cryptopals.SEAMatchRestrictionWork
