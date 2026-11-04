import SEAVeluPreparedWork
import SEAVeluIntegerTargetBridge

set_option autoImplicit false
set_option Elab.async false

/-! All three proposed target coordinates are reduced eagerly before
the parent's tuple comparison, even if its first coordinate mismatches. -/
namespace Cryptopals.SEAVeluTargetNormalize

open SEAFieldScalarWork

abbrev Triple := Int × Int × Int

def coefficients (value : Triple) : List Int := [value.1,value.2.1,value.2.2]

def Within (bits : Nat) (value : Triple) : Prop :=
  value.1.natAbs.size ≤ bits ∧ value.2.1.natAbs.size ≤ bits ∧ value.2.2.natAbs.size ≤ bits

def value (csharp : Bool) (p : Nat) (target : Triple) : Triple :=
  (normalize csharp p target.1,normalize csharp p target.2.1,normalize csharp p target.2.2)

def work (csharp : Bool) (p : Nat) (target : Triple) : Nat :=
  normalizeCost csharp p target.1+normalizeCost csharp p target.2.1+normalizeCost csharp p target.2.2+4

def budget (p bits : Nat) : Nat := 3*normalizeBudget p bits+4

theorem coefficients_length (target : Triple) : (coefficients target).length=3 := rfl

theorem coefficients_injective (left right : Triple) : coefficients left=coefficients right ↔ left=right := by
  rcases left with ⟨x,y,z⟩
  rcases right with ⟨u,v,w⟩
  simp [coefficients]

theorem within_coefficients (bits : Nat) (target : Triple) (within : Within bits target) :
    SEASeriesReductionWork.Bounded (coefficients target) bits := by
  intro coefficient member
  simp only [coefficients,List.mem_cons,List.not_mem_nil,or_false] at member
  rcases member with rfl | rfl | rfl
  · exact within.1
  · exact within.2.1
  · exact within.2.2

theorem canonical_within (p : Nat) (target : Triple) (canonical : SEAVeluPreparedWork.Canonical p target) :
    Within p.size target :=
  ⟨SchoofCrtStepWork.canonical_bits _ p p.size canonical.1 (Nat.le_refl _),
    SchoofCrtStepWork.canonical_bits _ p p.size canonical.2.1 (Nat.le_refl _),
    SchoofCrtStepWork.canonical_bits _ p p.size canonical.2.2 (Nat.le_refl _)⟩

theorem normalized_canonical (csharp : Bool) (p : Nat) (positive : 0<p) (target : Triple) :
    SEAVeluPreparedWork.Canonical p (value csharp p target) :=
  ⟨normalize_canonical csharp p positive _,normalize_canonical csharp p positive _,normalize_canonical csharp p positive _⟩

theorem complete_cost (csharp : Bool) (p bits : Nat) (positive : 0<p) (target : Triple) (within : Within bits target) :
    work csharp p target ≤ budget p bits := by
  have first := normalize_complete_cost csharp p bits positive target.1 within.1
  have second := normalize_complete_cost csharp p bits positive target.2.1 within.2.1
  have third := normalize_complete_cost csharp p bits positive target.2.2 within.2.2
  unfold work budget
  omega

theorem host_agreement (p : Nat) (positive : 0<p) (target : Triple) : value false p target=value true p target := by
  simp only [value,normalization_host_agreement p positive]

theorem field_value (csharp : Bool) (p : Nat) (positive : 0<p) (target : Triple) :
    SEAVeluIntegerTargetBridge.castTarget p (value csharp p target)=SEAVeluIntegerTargetBridge.castTarget p target := by
  simp only [value,SEAVeluIntegerTargetBridge.castTarget,normalize_field csharp p positive]

end Cryptopals.SEAVeluTargetNormalize
