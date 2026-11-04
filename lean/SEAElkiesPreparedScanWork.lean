import SEAElkiesScanSelection
import SEAElkiesFreshImageRuntime

set_option autoImplicit false

/-! Complete fresh component entry: manual modulus construction, actual
initialization and seed/Frobenius preparation followed by the whole signed
scan and final selection. The empty cache and every intermediate bound
are derived, including the optional-root rejection prefix. -/
namespace Cryptopals.SEAElkiesPreparedScanWork

open SchoofPointRuntime SchoofPointScheduleBounds SchoofReachedWork
open SEAElkiesOriginalImageInputs

abbrev Point := SEAElkiesScanProgram.Point
abbrev Value := SEAElkiesScanProgram.Value

theorem point_good (p height width : Nat) (point : Point)
    (canonical : SEAElkiesSeedImageWork.PointCanonical p point)
    (bounded : SEAElkiesSeedImageWork.PointBounded height width point) : GoodPoint p height width point :=
  ⟨⟨canonical.1,bounded.1⟩,⟨canonical.2.1,bounded.2.1⟩,⟨canonical.2.2,bounded.2.2⟩⟩

theorem input_bound (p : Nat) (a b : Int) (low : List Int) (lead : Int) (root : Option (List Int)) :
    SchoofSignedProductWork.Bounded (height p a b low lead root) (width low root) [a] := by
  have params := parameter_bits p a b low lead root
  have widths := width_at_least_four low root
  refine ⟨by simp only [List.length_singleton]; omega,?_⟩
  intro value member
  have same := List.mem_singleton.mp member
  subst value
  exact params.1

noncomputable def execute (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)] (a b : Int)
    (componentLow : List Int) (componentLead : Int) (nonzero : (componentLead:ZMod p)≠0)
    (positive : 0 < componentLow.length) (root : Option (List Int))
    (ell : Nat) (kernelLow : List Int) (kernelLead : Int) : Report Runtime Value (Option Nat) :=
  let ctx := SEAElkiesFreshImageRuntime.context csharp p a b componentLow componentLead nonzero positive root
  let prepared := SEAElkiesFreshImageRuntime.execute csharp p a b componentLow componentLead nonzero root
  match prepared.value with
  | none => ⟨.ok none,prepared.state,prepared.cost+4⟩
  | some images =>
      let scanned := SEAElkiesScanSelection.execute ctx ell kernelLow kernelLead [a] images.2 images.1 prepared.state
      ⟨scanned.result,scanned.state,prepared.cost+scanned.cost+4⟩

noncomputable def budget (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)] (a b : Int)
    (componentLow : List Int) (componentLead : Int) (nonzero : (componentLead:ZMod p)≠0)
    (positive : 0 < componentLow.length) (root : Option (List Int))
    (ell : Nat) (kernelLow : List Int) (kernelLead : Int) : Nat :=
  let ctx := SEAElkiesFreshImageRuntime.context csharp p a b componentLow componentLead nonzero positive root
  let q := SEAElkiesScanControl.queries ((ell-1)/2)
  SEAElkiesConstructedImageWork.budget csharp p a b componentLow componentLead root+
    SEAElkiesScanSelection.budget ctx ell kernelLow kernelLead+q*queryBudget ctx q+4

theorem complete (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)] (a b : Int)
    (componentLow : List Int) (componentLead : Int) (nonzero : (componentLead:ZMod p)≠0)
    (positive : 0 < componentLow.length) (root : Option (List Int))
    (ell : Nat) (level : 3 ≤ ell) (kernelLow : List Int) (kernelLead : Int) :
    let ctx := SEAElkiesFreshImageRuntime.context csharp p a b componentLow componentLead nonzero positive root
    let actual := execute csharp p a b componentLow componentLead nonzero positive root ell kernelLow kernelLead
    Valid ctx actual.state ∧ actual.state.units.length ≤ SEAElkiesScanControl.queries ((ell-1)/2) ∧
      (∀ value, actual.result=.ok (some value) → value.size ≤ ell.size) ∧
      actual.cost+statePotential ctx actual.state ≤ budget csharp p a b componentLow componentLead nonzero positive root ell kernelLow kernelLead := by
  let ctx := SEAElkiesFreshImageRuntime.context csharp p a b componentLow componentLead nonzero positive root
  let prepared := SEAElkiesFreshImageRuntime.execute csharp p a b componentLow componentLead nonzero root
  have initialValid := SEAElkiesFreshImageRuntime.runtime_valid csharp p a b componentLow componentLead nonzero positive root
  have initialCost := SEAElkiesFreshImageRuntime.complete_cost csharp p a b componentLow componentLead nonzero positive root
  have empty : prepared.state.units=[] := rfl
  cases found : prepared.value with
  | none =>
      have report : execute csharp p a b componentLow componentLead nonzero positive root ell kernelLow kernelLead=
          ⟨.ok none,prepared.state,prepared.cost+4⟩ := by
        unfold execute
        change (match prepared.value with | none => _ | some images => _)=_
        rw [found]
      dsimp only
      rw [report]
      refine ⟨initialValid,by simp only [empty,List.length_nil]; omega,?_,?_⟩
      · intro value impossible; cases impossible
      · change prepared.cost+statePotential ctx prepared.state ≤ _ at initialCost
        change prepared.cost+4+statePotential ctx prepared.state ≤ _
        unfold budget
        dsimp only
        omega
  | some images =>
      have frames := SEAElkiesFreshImageRuntime.returned_frame csharp p a b componentLow componentLead nonzero root images found
      have scan := SEAElkiesScanSelection.complete_checked ctx ell level kernelLow kernelLead [a]
        (input_bound p a b componentLow componentLead root) images.2 images.1
        (point_good p _ _ images.2 frames.2.1 frames.2.2) (point_good p _ _ images.1 frames.1.1 frames.1.2)
        prepared.state initialValid
      have report : execute csharp p a b componentLow componentLead nonzero positive root ell kernelLow kernelLead=
          ⟨(SEAElkiesScanSelection.execute ctx ell kernelLow kernelLead [a] images.2 images.1 prepared.state).result,
            (SEAElkiesScanSelection.execute ctx ell kernelLow kernelLead [a] images.2 images.1 prepared.state).state,
            prepared.cost+(SEAElkiesScanSelection.execute ctx ell kernelLow kernelLead [a] images.2 images.1 prepared.state).cost+4⟩ := by
        unfold execute
        change (match prepared.value with | none => _ | some images => _)=_
        rw [found]
      dsimp only
      rw [report]
      refine ⟨scan.2.1,?_,?_,?_⟩
      · have growth := scan.2.2.1
        simpa only [entries,empty,List.length_nil,Nat.zero_add] using growth
      · intro value returned
        exact scan.2.2.2.1 (some value) returned value rfl
      · have work := scan.2.2.2.2
        change prepared.cost+statePotential ctx prepared.state ≤ _ at initialCost
        change _ ≤ SEAElkiesScanSelection.budget ctx ell kernelLow kernelLead+
          SEAElkiesScanControl.queries ((ell-1)/2)*queryBudget ctx
            (prepared.state.units.length+SEAElkiesScanControl.queries ((ell-1)/2))+statePotential ctx prepared.state at work
        rw [empty,List.length_nil,Nat.zero_add] at work
        change prepared.cost+(SEAElkiesScanSelection.execute ctx ell kernelLow kernelLead [a] images.2 images.1 prepared.state).cost+4+
          statePotential ctx (SEAElkiesScanSelection.execute ctx ell kernelLow kernelLead [a] images.2 images.1 prepared.state).state ≤
          SEAElkiesConstructedImageWork.budget csharp p a b componentLow componentLead root+
            SEAElkiesScanSelection.budget ctx ell kernelLow kernelLead+
            SEAElkiesScanControl.queries ((ell-1)/2)*queryBudget ctx (SEAElkiesScanControl.queries ((ell-1)/2))+4
        omega

theorem rejected_prefix (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)] (a b : Int)
    (componentLow : List Int) (componentLead : Int) (nonzero : (componentLead:ZMod p)≠0)
    (positive : 0 < componentLow.length) (root : Option (List Int))
    (ell : Nat) (kernelLow : List Int) (kernelLead : Int)
    (rejected : (SEAElkiesFreshImageRuntime.execute csharp p a b componentLow componentLead nonzero root).value=none) :
    execute csharp p a b componentLow componentLead nonzero positive root ell kernelLow kernelLead=
      ⟨.ok none,(SEAElkiesFreshImageRuntime.execute csharp p a b componentLow componentLead nonzero root).state,
        (SEAElkiesFreshImageRuntime.execute csharp p a b componentLow componentLead nonzero root).cost+4⟩ := by
  unfold execute
  dsimp only
  rw [rejected]

end Cryptopals.SEAElkiesPreparedScanWork
