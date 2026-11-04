import SEAElkiesPreparedImageWork

set_option autoImplicit false

/-! Explicit envelopes from the original modulus, curve and optional
root. Heights use a maximum, not a sum over coefficients. Nothing is
measured from a successful intermediate result. -/
namespace Cryptopals.SEAElkiesOriginalImageInputs

open SchoofIntBridge SchoofCanonicalCoefficients SchoofFixedCanonicalArrays
open SchoofSignedProductWork

def cellBits (values : List Int) : Nat :=
  values.foldr (fun value rest => max value.natAbs.size rest) 0

def rootValues (root : Option (List Int)) : List Int := root.getD []

def width (low : List Int) (root : Option (List Int)) : Nat :=
  max 4 (max (low.length+1) (rootValues root).length)

def height (p : Nat) (a b : Int) (low : List Int) (lead : Int) (root : Option (List Int)) : Nat :=
  max p.size (max a.natAbs.size (max b.natAbs.size
    (max (cellBits (low++[lead])) (cellBits (rootValues root)))))+1

def cubic (a b : Int) : List Int := [b,a,0,1]

theorem member_bits (values : List Int) (value : Int) (member : value ∈ values) :
    value.natAbs.size ≤ cellBits values := by
  induction values with
  | nil => cases member
  | cons head tail ih =>
      rcases List.mem_cons.mp member with rfl|member
      · exact Nat.le_max_left _ _
      · exact (ih member).trans (Nat.le_max_right _ _)

theorem field_bits (p : Nat) (a b : Int) (low : List Int) (lead : Int) (root : Option (List Int)) :
    p.size ≤ height p a b low lead root := by unfold height; omega

theorem field_within (p : Nat) (a b : Int) (low : List Int) (lead : Int) (root : Option (List Int)) :
    p < 2^(height p a b low lead root) :=
  Nat.size_le.mp (field_bits p a b low lead root)

theorem parameter_bits (p : Nat) (a b : Int) (low : List Int) (lead : Int) (root : Option (List Int)) :
    a.natAbs.size ≤ height p a b low lead root ∧ b.natAbs.size ≤ height p a b low lead root ∧
      1 ≤ height p a b low lead root := by unfold height; omega

theorem width_at_least_four (low : List Int) (root : Option (List Int)) : 4 ≤ width low root :=
  Nat.le_max_left _ _

theorem original_modulus_bounded (p : Nat) (a b : Int) (low : List Int) (lead : Int) (root : Option (List Int)) :
    Bounded (height p a b low lead root) (width low root) (low++[lead]) := by
  constructor
  · simp only [List.length_append,List.length_singleton]
    unfold width
    omega
  intro value member
  have bounded := member_bits (low++[lead]) value member
  unfold height
  omega

theorem original_root_bounded (p : Nat) (a b : Int) (low : List Int) (lead : Int) (root : Option (List Int))
    (values : List Int) (found : root=some values) :
    Bounded (height p a b low lead root) (width low root) values := by
  subst root
  constructor
  · change values.length ≤ max 4 (max (low.length+1) values.length)
    omega
  intro value member
  have bounded := member_bits values value member
  change value.natAbs.size ≤ max p.size (max a.natAbs.size
    (max b.natAbs.size (max (cellBits (low++[lead])) (cellBits values))))+1
  omega

theorem raw_cubic_bounded (p : Nat) (a b : Int) (low : List Int) (lead : Int) (root : Option (List Int)) :
    Bounded (height p a b low lead root) (width low root) (cubic a b) := by
  have params := parameter_bits p a b low lead root
  constructor
  · exact width_at_least_four low root
  intro value member
  simp only [cubic,List.mem_cons,List.not_mem_nil,or_false] at member
  rcases member with rfl|rfl|rfl|rfl
  · exact params.2.1
  · exact params.1
  · change 0 ≤ _; omega
  · change 1 ≤ _; exact params.2.2

theorem normalized_low_bounds (p : Nat) [Fact (Nat.Prime p)] (a b : Int) (low : List Int)
    (lead : Int) (nonzero : (lead : ZMod p)≠0) (root : Option (List Int)) :
    let initial := SchoofModulusConstructionWork.low p low lead nonzero
    Canonical p initial ∧ initial.length=low.length ∧
      Bounded (height p a b low lead root) (width low root) initial := by
  have canonical := SchoofModulusConstructionWork.low_canonical p low lead nonzero
  have length := SchoofModulusConstructionWork.low_length p low lead nonzero
  refine ⟨canonical,length,?_⟩
  apply canonical_bounded p _ _ (field_within p a b low lead root) _ canonical
  rw [length]
  unfold width
  omega

end Cryptopals.SEAElkiesOriginalImageInputs
