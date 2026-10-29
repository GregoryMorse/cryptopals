import SEAClassicBranchLayout
import SEAOrderedPairWork

set_option autoImplicit false

/-! Target projections and the manual ordered sign pair. The values are
already computed when projection starts; no arithmetic branch is repeated
while constructing or deduplicating the output list. -/
namespace Cryptopals.SEAClassicTargetValues

structure Target (T : Type) where
  a : T
  b : T
  sum : T
  deriving DecidableEq

def regular {T : Type} (csharp : Bool) (env : Nat → T) : Target T :=
  if csharp then ⟨env 153,env 159,env 165⟩ else ⟨env 150,env 156,env 162⟩

def signA (csharp : Bool) : Nat := if csharp then 79 else 76
def signPlus (csharp : Bool) : Nat := if csharp then 85 else 82
def signMinus (csharp : Bool) : Nat := if csharp then 91 else 88

def signed (csharp : Bool) (env : Nat → Int) : List (Target Int) :=
  (SEAOrderedPairWork.ordered (env (signPlus csharp)) (env (signMinus csharp))).map
    (fun b => ⟨env (signA csharp),b,0⟩)

theorem regular_components {T : Type} (property : T → Prop) (csharp : Bool) (env : Nat → T)
    (valid : ∀ register ∈ SEAClassicBranchLayout.regularOutputs csharp, property (env register)) :
    property (regular csharp env).a ∧ property (regular csharp env).b ∧ property (regular csharp env).sum := by
  cases csharp
  · exact ⟨valid 150 (by simp [SEAClassicBranchLayout.regularOutputs]),
      valid 156 (by simp [SEAClassicBranchLayout.regularOutputs]),valid 162 (by simp [SEAClassicBranchLayout.regularOutputs])⟩
  · exact ⟨valid 153 (by simp [SEAClassicBranchLayout.regularOutputs]),
      valid 159 (by simp [SEAClassicBranchLayout.regularOutputs]),valid 165 (by simp [SEAClassicBranchLayout.regularOutputs])⟩

theorem sign_registers (csharp : Bool) :
    signA csharp ∈ SEAClassicBranchLayout.signOutputs csharp ∧
      signPlus csharp ∈ SEAClassicBranchLayout.signOutputs csharp ∧
      signMinus csharp ∈ SEAClassicBranchLayout.signOutputs csharp := by
  cases csharp <;> decide

theorem signed_components (property : Int → Prop) (zero : property 0) (csharp : Bool) (env : Nat → Int)
    (valid : ∀ register ∈ SEAClassicBranchLayout.signOutputs csharp, property (env register)) :
    ∀ target ∈ signed csharp env, property target.a ∧ property target.b ∧ property target.sum := by
  intro target member
  obtain ⟨b,chosen,same⟩ := List.mem_map.mp member
  subst target
  have registers := sign_registers csharp
  refine ⟨valid _ registers.1,?_,zero⟩
  rcases (SEAOrderedPairWork.mem_ordered b _ _).mp chosen with equal | equal
  · subst b; exact valid _ registers.2.1
  · subst b; exact valid _ registers.2.2

theorem signed_length (csharp : Bool) (env : Nat → Int) :
    (signed csharp env).length=if env (signPlus csharp)=env (signMinus csharp) then 1 else 2 := by
  simp only [signed,List.length_map,SEAOrderedPairWork.length_exact]

theorem signed_nonempty (csharp : Bool) (env : Nat → Int) : signed csharp env ≠ [] := by
  intro empty
  have lengths := signed_length csharp env
  rw [empty] at lengths
  split_ifs at lengths

theorem signed_unique (csharp : Bool) (env : Nat → Int) : (signed csharp env).Nodup := by
  apply List.Nodup.map _ (SEAOrderedPairWork.no_duplicates _ _)
  intro left right same
  exact congrArg Target.b same

theorem signed_ordered (csharp : Bool) (env : Nat → Int) :
    (signed csharp env).Pairwise (fun left right => left.b < right.b) := by
  simpa only [signed,List.pairwise_map] using
    SEAOrderedPairWork.strictly_ordered (env (signPlus csharp)) (env (signMinus csharp))

theorem signed_covers (csharp : Bool) (env : Nat → Int) (b : Int) :
    (⟨env (signA csharp),b,0⟩ : Target Int) ∈ signed csharp env ↔
      b=env (signPlus csharp) ∨ b=env (signMinus csharp) := by
  constructor
  · intro member
    obtain ⟨other,chosen,same⟩ := List.mem_map.mp member
    have equal : other=b := congrArg Target.b same
    subst other
    exact (SEAOrderedPairWork.mem_ordered b _ _).mp chosen
  · intro chosen
    exact List.mem_map.mpr ⟨b,(SEAOrderedPairWork.mem_ordered b _ _).mpr chosen,rfl⟩

end Cryptopals.SEAClassicTargetValues
