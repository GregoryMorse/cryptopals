import Mathlib.Tactic

set_option autoImplicit false

/-! Work accounting for a reached binary retry tree. A waiting node is a
constructed child whose visit has not started. In particular a left-hand
abort leaves the already constructed right sibling in the tree. Nodes
are occurrences, so equal component values never merge their histories.
The split fee owns both child constructors; their retained potentials are
transferred to the children, not charged as new constructors on entry. -/
namespace Cryptopals.SchoofPartialRetryWork

universe u
variable {C : Type u}

inductive Tree (C : Type u) where
  | waiting (component : C)
  | finished (component : C) (fee retained : Nat)
  | branched (component : C) (fee retained : Nat) (left right : Tree C)

def root : Tree C → C
  | .waiting component | .finished component _ _ | .branched component _ _ _ _ => component

def work : Tree C → Nat
  | .waiting _ => 0
  | .finished _ fee _ => fee
  | .branched _ fee _ left right => fee+work left+work right

def retained (potential : C → Nat) : Tree C → Nat
  | .waiting component => potential component
  | .finished _ _ saved => saved
  | .branched _ _ saved left right => saved+retained potential left+retained potential right

def created : Tree C → Nat
  | .waiting _ | .finished _ _ _ => 1
  | .branched _ _ _ left right => 1+created left+created right

def visited : Tree C → Nat
  | .waiting _ => 0
  | .finished _ _ _ => 1
  | .branched _ _ _ left right => 1+visited left+visited right

def splits : Tree C → Nat
  | .waiting _ | .finished _ _ _ => 0
  | .branched _ _ _ left right => 1+splits left+splits right

def allowance (budget : C → Nat) : Tree C → Nat
  | .waiting _ => 0
  | .finished component _ _ => budget component
  | .branched component _ _ left right => budget component+allowance budget left+allowance budget right

inductive Law (weight potential budget : C → Nat) : Tree C → Prop where
  | waiting (component : C) (positive : 0<weight component) : Law weight potential budget (.waiting component)
  | finished (component : C) (fee saved : Nat) (positive : 0<weight component)
      (paid : fee+saved≤budget component+potential component) :
      Law weight potential budget (.finished component fee saved)
  | branched (component : C) (fee saved : Nat) (left right : Tree C)
      (leftLaw : Law weight potential budget left) (rightLaw : Law weight potential budget right)
      (conserved : weight (root left)+weight (root right)=weight component)
      (paid : fee+saved+potential (root left)+potential (root right)≤budget component+potential component) :
      Law weight potential budget (.branched component fee saved left right)

theorem created_positive (tree : Tree C) : 0<created tree := by
  cases tree <;> simp only [created] <;> omega

theorem visited_le_created (tree : Tree C) : visited tree≤created tree := by
  induction tree with
  | waiting => simp only [visited,created]; omega
  | finished => exact le_rfl
  | branched component fee saved left right ihl ihr =>
      simp only [visited,created]
      omega

theorem created_eq_twice_splits_add_one (tree : Tree C) : created tree=2*splits tree+1 := by
  induction tree with
  | waiting => rfl
  | finished => rfl
  | branched component fee saved left right ihl ihr =>
      simp only [created,splits]
      omega

theorem root_positive (weight potential budget : C → Nat) (tree : Tree C)
    (law : Law weight potential budget tree) : 0<weight (root tree) := by
  induction law with
  | waiting component positive => exact positive
  | finished component fee saved positive paid => exact positive
  | branched component fee saved left right leftLaw rightLaw conserved paid ihl ihr =>
      change 0<weight component
      omega

theorem created_bound (weight potential budget : C → Nat) (tree : Tree C)
    (law : Law weight potential budget tree) : created tree≤2*weight (root tree)-1 := by
  induction law with
  | waiting component positive => simp only [created,root]; omega
  | finished component fee saved positive paid => simp only [created,root]; omega
  | branched component fee saved left right leftLaw rightLaw conserved paid ihl ihr =>
      have lp := root_positive weight potential budget left leftLaw
      have rp := root_positive weight potential budget right rightLaw
      simp only [created,root]
      omega

theorem visited_bound (weight potential budget : C → Nat) (tree : Tree C)
    (law : Law weight potential budget tree) : visited tree≤2*weight (root tree)-1 :=
  (visited_le_created tree).trans (created_bound weight potential budget tree law)

theorem split_bound (weight potential budget : C → Nat) (tree : Tree C)
    (law : Law weight potential budget tree) : splits tree≤weight (root tree)-1 := by
  have count := created_bound weight potential budget tree law
  have exactCount := created_eq_twice_splits_add_one tree
  omega

theorem complete_cost (weight potential budget : C → Nat) (tree : Tree C)
    (law : Law weight potential budget tree) :
    work tree+retained potential tree≤allowance budget tree+potential (root tree) := by
  induction law with
  | waiting component positive => exact le_rfl
  | finished component fee saved positive paid => exact paid
  | branched component fee saved left right leftLaw rightLaw conserved paid ihl ihr =>
      simp only [work,retained,allowance,root]
      omega

def Envelope (budget : C → Nat) (bound : Nat) : Tree C → Prop
  | .waiting _ => True
  | .finished component _ _ => budget component≤bound
  | .branched component _ _ left right => budget component≤bound ∧ Envelope budget bound left ∧ Envelope budget bound right

theorem allowance_bound (budget : C → Nat) (bound : Nat) (tree : Tree C)
    (envelope : Envelope budget bound tree) : allowance budget tree≤visited tree*bound := by
  induction tree with
  | waiting => simp only [allowance,visited,Nat.zero_mul,le_refl]
  | finished component fee saved => simpa only [Envelope,allowance,visited,Nat.one_mul] using envelope
  | branched component fee saved left right ihl ihr =>
      have leftBound := ihl envelope.2.1
      have rightBound := ihr envelope.2.2
      have localBound := envelope.1
      simp only [allowance,visited,Nat.add_mul,Nat.one_mul]
      omega

theorem uniform_complete_cost (weight potential budget : C → Nat) (bound : Nat) (tree : Tree C)
    (law : Law weight potential budget tree) (envelope : Envelope budget bound tree) :
    work tree+retained potential tree≤(2*weight (root tree)-1)*bound+potential (root tree) := by
  have total := complete_cost weight potential budget tree law
  have localBound := allowance_bound budget bound tree envelope
  have count := Nat.mul_le_mul_right bound (visited_bound weight potential budget tree law)
  omega

theorem unsigned_complete_cost (weight potential budget : C → Nat) (bound degree : Nat) (tree : Tree C)
    (law : Law weight potential budget tree) (envelope : Envelope budget bound tree)
    (unsigned : weight (root tree)=2*degree) :
    work tree+retained potential tree≤(4*degree-1)*bound+potential (root tree) := by
  simpa only [unsigned,← Nat.mul_assoc,show 2*2=4 from rfl] using
    uniform_complete_cost weight potential budget bound tree law envelope

theorem unvisited_right_retained (potential : C → Nat) (component sibling : C) (fee saved : Nat) (left : Tree C) :
    work (.branched component fee saved left (.waiting sibling))=fee+work left ∧
      retained potential (.branched component fee saved left (.waiting sibling))=saved+retained potential left+potential sibling ∧
      created (.branched component fee saved left (.waiting sibling))=created left+2 ∧
      visited (.branched component fee saved left (.waiting sibling))=visited left+1 := by
  simp only [work,retained,created,visited,Nat.add_zero]
  exact ⟨trivial,trivial,by omega,by omega⟩

end Cryptopals.SchoofPartialRetryWork
