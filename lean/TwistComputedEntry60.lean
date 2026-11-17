import TwistObserved60

set_option autoImplicit false
set_option Elab.async false

namespace Cryptopals.TwistComputedEntry60
open TwistParameters60 TwistPlan60

def sourceCoordinate (count order : Nat) (factors : List Nat) : Nat :=
  ((TwistPointSource60.select count order factors).1.map Prod.fst).getD 0

theorem source_coordinate (count order : Nat) (factors : List Nat) (point next : Nat)
    (found : (TwistPointSource60.select count order factors).1 = some (point,next)) :
    sourceCoordinate count order factors = point := by
  simp only [sourceCoordinate, found, Option.map_some, Option.getD_some]

/-- Cache each selected coordinate once; candidate scans read this table
rather than repeating the point search for every trial scalar. -/
def collectSources (count : Nat) : List Nat → Option (List (Nat × Nat)) × Nat
  | [] => (some [], 0)
  | order :: rest =>
      let first := TwistPointSource60.select count order [order]
      match first.1 with
      | none => (none, first.2)
      | some value =>
          let later := collectSources count rest
          (later.1.map (fun entries => (order,value.1) :: entries), first.2 + later.2)

theorem collection_from_sources (count : Nat) (queries : List Nat) (limit : Nat)
    (sources : ∀ order ∈ queries, ∃ value,
      (TwistPointSource60.select count order [order]).1 = some value ∧
      (TwistPointSource60.select count order [order]).2 ≤ limit) :
    (collectSources count queries).1 = some (queries.map fun order =>
      (order, sourceCoordinate count order [order])) ∧
      (collectSources count queries).2 ≤ limit * queries.length := by
  induction queries with
  | nil => exact ⟨rfl, by simp [collectSources]⟩
  | cons order rest ih =>
      obtain ⟨value, found, work⟩ := sources order (by simp)
      have later := ih (fun query member => sources query (by simp [member]))
      have coordinate := source_coordinate count order [order] value.1 value.2 found
      constructor
      · simp only [collectSources, found, later.1, Option.map_some, List.map_cons, coordinate]
      · simp only [collectSources, found, List.length_cons]
        nlinarith [later.2]

structure Prepared where
  small : List (Nat × Nat)
  combined : Nat

def lookup (prepared : Prepared) (order : Nat) : Nat := (prepared.small.lookup order).getD 0

def prepare (count : Nat) : Option Prepared × Nat :=
  let small := collectSources count (orders count)
  match small.1 with
  | none => (none, small.2)
  | some entries =>
      let combined := TwistPointSource60.select count (modulus count) (orders count)
      (combined.1.map (fun value => ⟨entries,value.1⟩), small.2 + combined.2)

/-- Proof normal form of the computed source table, never a caller-supplied
successful table or a replacement for the dynamic count argument. -/
def normal : Prepared :=
  ⟨(orders referenceCount).map (fun order =>
      (order, sourceCoordinate referenceCount order [order])),
    sourceCoordinate referenceCount (modulus referenceCount) (orders referenceCount)⟩

/-- Keep the finite source recursion symbolic during composition. In
particular, kernel conversion need not unfold a field-size recursion just
to instantiate a concrete, already-certified source table. -/
theorem prepare_of_results (count : Nat) (entries : List (Nat × Nat)) (point next : Nat)
    (small : (collectSources count (orders count)).1 = some entries)
    (combined : (TwistPointSource60.select count (modulus count) (orders count)).1 = some (point,next)) :
    (prepare count).1 = some (Prepared.mk entries point) ∧
      (prepare count).2 = (collectSources count (orders count)).2 +
        (TwistPointSource60.select count (modulus count) (orders count)).2 := by
  simp only [prepare, small, combined, Option.map_some, and_self]

theorem prepare_reference : (prepare referenceCount).1 = some normal ∧
    (prepare referenceCount).2 ≤ 1034 := by
  have small := collection_from_sources referenceCount (orders referenceCount) 5
    TwistPointSource60.prime_sources
  obtain ⟨value, found, work⟩ := TwistPointSource60.combined_source
  have coordinate := source_coordinate referenceCount (modulus referenceCount)
    (orders referenceCount) value.1 value.2 found
  have composed := prepare_of_results referenceCount _ value.1 value.2 small.1 found
  constructor
  · exact composed.1.trans (congrArg some
      (congrArg (Prepared.mk _) coordinate.symm))
  · rw [composed.2]
    have length := readout_sizes.1
    nlinarith [small.2]

theorem lookup_tabulated (queries : List Nat) (value : Nat → Nat) (order : Nat)
    (member : order ∈ queries) :
    ((queries.map fun query => (query,value query)).lookup order).getD 0 = value order := by
  induction queries with
  | nil => cases member
  | cons first rest ih =>
      by_cases same : first = order
      · subst first
        simp
      · have different : order ≠ first := Ne.symm same
        have later : order ∈ rest := by simpa only [List.mem_cons, different, false_or] using member
        have unequal : (order == first) = false := beq_eq_false_iff_ne.mpr different
        simpa only [List.map_cons, List.lookup_cons, unequal] using ih later

theorem lookup_normal (order : Nat) (member : order ∈ orders referenceCount) :
    lookup normal order = TwistObserved60.coordinate order := by
  exact lookup_tabulated (orders referenceCount)
    (fun query => sourceCoordinate referenceCount query [query]) order member

theorem prepare_computed (accelerated : Bool) (template : SEAOriginalGeneratedEntry.Input)
    (rounds cap : Nat) (tables : SEAEntryPrimalityWork.Tables) :
    (prepare (TwistOrder60.twistCount accelerated template rounds cap tables)).1 = some normal ∧
    (prepare (TwistOrder60.twistCount accelerated template rounds cap tables)).2 ≤ 1034 := by
  rw [(TwistOrder60.computed_published_counts accelerated template rounds cap tables).2]
  exact prepare_reference

end Cryptopals.TwistComputedEntry60
