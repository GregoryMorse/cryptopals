import AffineRowRefinement

set_option autoImplicit false
set_option Elab.async false

/-! A finite affine feasibility recurrence on a supplied list of linear equations.
The recurrence visits each equation in order and stops at the first inconsistent prefix. -/
namespace Cryptopals.AffineRowScan

open AffineRowRefinement

variable (K V : Type*) [Field K] [AddCommGroup V] [Module K V]

structure Row where
  linear : V →ₗ[K] K
  rhs : K

structure Coset where
  base : V
  directions : Submodule K V

structure Report where
  remaining : Option (Coset K V)
  visited : Nat
  informative : Nat
  redundant : Nat

variable {K V}

def feasible (initial : Coset K V) (rows : List (Row K V)) : Set V :=
  {point | point ∈ translate initial.directions initial.base ∧
    ∀ row ∈ rows, row.linear point = row.rhs}

def solutions : Option (Coset K V) → Set V
  | none => ∅
  | some space => translate space.directions space.base

def Report.inconsistent (report : Report K V) : Nat :=
  if report.remaining.isNone then 1 else 0

def Report.work (report : Report K V) (informativeCost redundantCost contradictionCost : Nat) : Nat :=
  report.informative * informativeCost + report.redundant * redundantCost +
    report.inconsistent * contradictionCost

private def visit (informative : Bool) (continuation : Report K V) : Report K V :=
  { continuation with
    visited := continuation.visited + 1
    informative := continuation.informative + (if informative then 1 else 0)
    redundant := continuation.redundant + (if informative then 0 else 1) }

private noncomputable def refineCoset (initial : Coset K V) (row : Row K V)
    (informative : Informative initial.directions row.linear) : Coset K V :=
  ⟨(informative_nonempty initial.directions initial.base row.linear row.rhs informative).choose,
    initial.directions ⊓ row.linear.ker⟩

private theorem refine_coset_exact (initial : Coset K V) (row : Row K V)
    (informative : Informative initial.directions row.linear) :
    translate (refineCoset initial row informative).directions (refineCoset initial row informative).base =
      constrain initial.directions initial.base row.linear row.rhs :=
  (constrain_translate initial.directions initial.base row.linear row.rhs
    (informative_nonempty initial.directions initial.base row.linear row.rhs informative).choose_spec).symm

open scoped Classical in
noncomputable def scan (initial : Coset K V) : List (Row K V) → Report K V
  | [] => ⟨some initial, 0, 0, 0⟩
  | row :: rest =>
    if informative : Informative initial.directions row.linear then
      visit true (scan (refineCoset initial row informative) rest)
    else if row.linear initial.base = row.rhs then
      visit false (scan initial rest)
    else ⟨none, 1, 0, 0⟩

private theorem feasible_nil (initial : Coset K V) :
    feasible initial [] = translate initial.directions initial.base := by
  ext point
  simp [feasible]

private theorem feasible_nil_nonempty (initial : Coset K V) : (feasible initial []).Nonempty := by
  rw [feasible_nil]
  exact ⟨initial.base, by simp [translate]⟩

private theorem feasible_cons_replace (initial next : Coset K V) (row : Row K V)
    (rows : List (Row K V))
    (exactSlice : translate next.directions next.base = constrain initial.directions initial.base row.linear row.rhs) :
    feasible initial (row :: rows) = feasible next rows := by
  ext point
  simp only [feasible, Set.mem_ofPred_eq, exactSlice, constrain, List.forall_mem_cons]
  exact and_assoc.symm

private theorem feasible_cons_empty (initial : Coset K V) (row : Row K V) (rows : List (Row K V))
    (empty : constrain initial.directions initial.base row.linear row.rhs = ∅) :
    feasible initial (row :: rows) = ∅ := by
  apply Set.eq_empty_iff_forall_notMem.mpr
  intro point inAll
  have firstOnly : point ∈ constrain initial.directions initial.base row.linear row.rhs :=
    ⟨inAll.1, inAll.2 row List.mem_cons_self⟩
  rw [empty] at firstOnly
  exact firstOnly

structure Specification (initial : Coset K V) (rows : List (Row K V)) (report : Report K V) : Prop where
  exact_all : solutions report.remaining = feasible initial rows
  exact_prefix : solutions report.remaining = feasible initial (rows.take report.visited)
  earlier_feasible : ∀ prior < report.visited, (feasible initial (rows.take prior)).Nonempty
  visited_le : report.visited ≤ rows.length
  counted : report.visited = report.informative + report.redundant + report.inconsistent
  informative_le : report.informative ≤ Module.finrank K initial.directions
  consistent : ∀ terminal, report.remaining = some terminal →
    report.visited = rows.length ∧
      Module.finrank K terminal.directions + report.informative = Module.finrank K initial.directions

private theorem visit_spec (initial next : Coset K V) (row : Row K V) (rows : List (Row K V))
    (report : Report K V) (informative : Bool)
    (exactSlice : translate next.directions next.base = constrain initial.directions initial.base row.linear row.rhs)
    (drop : Module.finrank K next.directions + (if informative then 1 else 0) = Module.finrank K initial.directions)
    (prior : Specification next rows report) : Specification initial (row :: rows) (visit informative report) := by
  refine ⟨?_, ?_, ?_, Nat.succ_le_succ prior.visited_le, ?_, ?_, ?_⟩
  · rw [feasible_cons_replace initial next row rows exactSlice]
    exact prior.exact_all
  · change solutions report.remaining = feasible initial ((row :: rows).take (report.visited + 1))
    rw [List.take_succ_cons, feasible_cons_replace initial next row _ exactSlice]
    exact prior.exact_prefix
  · intro length shorter
    cases length with
    | zero => exact feasible_nil_nonempty initial
    | succ length =>
      rw [List.take_succ_cons, feasible_cons_replace initial next row _ exactSlice]
      exact prior.earlier_feasible length (Nat.lt_of_succ_lt_succ shorter)
  · have counted := prior.counted
    cases informative <;> simp [visit, Report.inconsistent] at counted ⊢ <;> omega
  · have bounded := prior.informative_le
    change report.informative + (if informative then 1 else 0) ≤ Module.finrank K initial.directions
    omega
  · intro terminal remains
    obtain ⟨visits, dimension⟩ := prior.consistent terminal remains
    refine ⟨congrArg (· + 1) visits, ?_⟩
    change Module.finrank K terminal.directions + (report.informative + (if informative then 1 else 0)) =
      Module.finrank K initial.directions
    omega

variable [FiniteDimensional K V]

theorem scan_spec (initial : Coset K V) (rows : List (Row K V)) :
    Specification initial rows (scan initial rows) := by
  classical
  induction rows generalizing initial with
  | nil =>
    rw [scan]
    refine ⟨(feasible_nil initial).symm, (feasible_nil initial).symm, ?_, Nat.le_refl _, rfl, Nat.zero_le _, ?_⟩
    · intro prior impossible
      exact (Nat.not_lt_zero prior impossible).elim
    · intro terminal remains
      obtain rfl := Option.some.inj remains
      exact ⟨rfl, Nat.add_zero _⟩
  | cons row rest ih =>
    rw [scan]
    by_cases informative : Informative initial.directions row.linear
    · rw [dite_eq_left informative]
      exact visit_spec initial _ row rest _ true (refine_coset_exact initial row informative)
        (informative_finrank initial.directions row.linear informative) (ih _)
    · rw [dite_eq_right informative]
      have dependent : initial.directions ≤ row.linear.ker := not_not.mp informative
      have slice := dependent_constrain initial.directions initial.base row.linear row.rhs dependent
      by_cases agrees : row.linear initial.base = row.rhs
      · rw [ite_eq_left agrees]
        rw [ite_eq_left agrees] at slice
        exact visit_spec initial initial row rest _ false slice.symm (Nat.add_zero _) (ih _)
      · rw [ite_eq_right agrees]
        rw [ite_eq_right agrees] at slice
        refine ⟨(feasible_cons_empty initial row rest slice).symm,
          (feasible_cons_empty initial row [] slice).symm, ?_, Nat.succ_le_succ (Nat.zero_le _), rfl, Nat.zero_le _, ?_⟩
        · intro prior before
          have zero : prior = 0 := Nat.lt_one_iff.mp before
          subst prior
          exact feasible_nil_nonempty initial
        · intro terminal impossible
          cases impossible

theorem inconsistent_iff_empty (initial : Coset K V) (rows : List (Row K V)) :
    (scan initial rows).remaining = none ↔ feasible initial rows = ∅ := by
  have exactSet := (scan_spec initial rows).exact_all
  cases remaining : (scan initial rows).remaining with
  | none => simp [← exactSet, remaining, solutions]
  | some terminal =>
    have member : terminal.base ∈ feasible initial rows := by
      rw [← exactSet, remaining]
      simp [solutions, translate]
    exact iff_of_false (by simp) (fun empty => by simp [empty] at member)

theorem singleton_iff_full_drop (initial : Coset K V) (rows : List (Row K V)) (terminal : Coset K V)
    (consistent : (scan initial rows).remaining = some terminal) :
    feasible initial rows = {terminal.base} ↔ (scan initial rows).informative = Module.finrank K initial.directions := by
  have spec := scan_spec initial rows
  have dimension := (spec.consistent terminal consistent).2
  have one : translate terminal.directions terminal.base = {terminal.base} ↔ terminal.directions = ⊥ := by
    constructor
    · intro singleton
      apply le_antisymm _ bot_le
      intro vector member
      have translated : vector + terminal.base ∈ translate terminal.directions terminal.base := by
        simpa [translate] using member
      rw [singleton, Set.mem_singleton_iff] at translated
      have zero : vector = 0 := add_right_cancel (translated.trans (zero_add _).symm)
      rw [zero]
      exact Submodule.zero_mem _
    · intro zero
      ext point
      simp [translate, zero, sub_eq_zero]
  rw [← spec.exact_all, consistent, solutions, one, ← Submodule.finrank_eq_zero]
  omega

theorem scan_work_le (initial : Coset K V) (rows : List (Row K V))
    (informativeCost redundantCost contradictionCost : Nat) :
    (scan initial rows).work informativeCost redundantCost contradictionCost ≤
      rows.length * max informativeCost (max redundantCost contradictionCost) := by
  let report := scan initial rows
  let cap := max informativeCost (max redundantCost contradictionCost)
  have spec := scan_spec initial rows
  have costOfInformative : informativeCost ≤ cap := le_max_left _ _
  have costOfRedundant : redundantCost ≤ cap := (le_max_left _ _).trans (le_max_right _ _)
  have costOfContradiction : contradictionCost ≤ cap := (le_max_right _ _).trans (le_max_right _ _)
  calc
    report.work informativeCost redundantCost contradictionCost ≤
        report.informative * cap + report.redundant * cap + report.inconsistent * cap :=
      Nat.add_le_add (Nat.add_le_add (Nat.mul_le_mul_left _ costOfInformative)
        (Nat.mul_le_mul_left _ costOfRedundant)) (Nat.mul_le_mul_left _ costOfContradiction)
    _ = report.visited * cap := by rw [spec.counted, Nat.add_mul, Nat.add_mul]
    _ ≤ rows.length * cap := Nat.mul_le_mul_right _ spec.visited_le

end Cryptopals.AffineRowScan
