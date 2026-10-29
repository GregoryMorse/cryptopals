import SEAModularRootCorrespondence

set_option autoImplicit false

/-! Integer/field correspondence for the charged root bodies. Canonical
representatives identify the actual positive remainders, manual powers,
unreduced triple update and final verification in both host programs. -/
namespace Cryptopals.SEATonelliIntegerBridgeWork

open SEAFieldScalarWork SEAModularRootPowerWork

theorem canonical_representative (p : Nat) [Fact (Nat.Prime p)] (value : Int)
    (canonical : 0 ≤ value ∧ value < p) : value=(((value : ZMod p).val) : Int) := by
  have same := ZMod.val_intCast (n:=p) value
  rw [Int.emod_eq_of_lt canonical.1 canonical.2] at same
  exact same.symm

theorem original_normalization (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)] (input : Int) :
    normalize csharp p input=(((input : ZMod p).val) : Int) := by
  rw [normalize_exact csharp p (Fact.out : Nat.Prime p).pos]
  exact (ZMod.val_intCast (n:=p) input).symm

theorem reduced_product (p : Nat) [Fact (Nat.Prime p)] (left right : ZMod p) :
    (SEAFieldPowerWork.multiply p left.val right.val ()).value=((left*right).val : Int) := by
  have representative := canonical_representative p _
    (SEAFieldPowerWork.multiply_canonical p (Fact.out : Nat.Prime p).pos left.val right.val ())
  have interpreted : ((SEAFieldPowerWork.multiply p left.val right.val ()).value : ZMod p)=left*right := by
    simp [SEAFieldPowerWork.multiply]
  rw [interpreted] at representative
  exact representative

def rawTriple (p : Nat) [Fact (Nat.Prime p)] (residue adjustment : ZMod p) : Int :=
  ((residue.val : Int)*adjustment.val*adjustment.val) % p

theorem unreduced_triple (p : Nat) [Fact (Nat.Prime p)] (residue adjustment : ZMod p) :
    rawTriple p residue adjustment=((residue*adjustment*adjustment).val : Int) := by
  have positive : (0 : Int) < p := by exact_mod_cast (Fact.out : Nat.Prime p).pos
  have canonical : 0 ≤ rawTriple p residue adjustment ∧ rawTriple p residue adjustment < p :=
    ⟨Int.emod_nonneg _ (by omega),Int.emod_lt_of_pos _ positive⟩
  have representative := canonical_representative p _ canonical
  have interpreted : (rawTriple p residue adjustment : ZMod p)=residue*adjustment*adjustment := by
    simp [rawTriple]
  rw [interpreted] at representative
  exact representative

theorem native_triple_remainder (p : Nat) [Fact (Nat.Prime p)] (residue adjustment : ZMod p) :
    ((residue.val : Int)*adjustment.val*adjustment.val).tmod p=rawTriple p residue adjustment := by
  rw [Int.tmod_eq_emod,ite_eq_left (Or.inl (by positivity :
    0 ≤ (residue.val : Int)*adjustment.val*adjustment.val))]
  simp only [Int.natCast_zero,sub_zero,rawTriple]

theorem shifted_one (exponent index : Nat) :
    ((1 : Nat) <<< (exponent-index-1))=2^(exponent-index-1) := by
  simp only [Nat.shiftLeft_eq_mul_pow,Nat.one_mul]

theorem manual_power_one_iff (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)]
    (base : ZMod p) (exponent : Nat) :
    (power csharp p base exponent).value=1 ↔ base^exponent=1 := by
  have one : (1 : ZMod p).val=1 := ZMod.val_one'' (Fact.out : Nat.Prime p).ne_one
  have oneInt : ((1 : ZMod p).val : Int)=1 := by rw [one]; rfl
  rw [power_value,← oneInt]
  constructor
  · intro same
    apply ZMod.val_injective p
    exact_mod_cast same
  · intro same; rw [same]

theorem manual_power_nonresidue_iff (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)]
    (base : ZMod p) (exponent : Nat) :
    (power csharp p base exponent).value=(p-1 : Nat) ↔ base^exponent = -1 := by
  have negative : (-1 : ZMod p).val=p-1 := by
    cases p with
    | zero => have := (Fact.out : Nat.Prime 0).pos; omega
    | succ n => exact ZMod.val_neg_one n
  rw [power_value,← negative]
  constructor
  · intro same
    apply ZMod.val_injective p
    exact_mod_cast same
  · intro same; rw [same]

theorem final_verification_iff (p : Nat) [Fact (Nat.Prime p)] (value root : ZMod p) :
    (SEAFieldPowerWork.multiply p root.val root.val ()).value=(value.val : Int) ↔ root^2=value := by
  rw [reduced_product]
  constructor
  · intro same
    apply ZMod.val_injective p
    have equal : (root*root).val=value.val := by exact_mod_cast same
    simpa only [pow_two] using equal
  · intro square
    simp only [← pow_two,square]

theorem update_integer_values (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)]
    (state : SEATonelliStep59.State (ZMod p)) (index : Nat) :
    let adjustment := power csharp p state.factor (2^(state.exponent-index-1))
    let next := SEATonelliStep59.step state index
    ((state.root.val : Int)*adjustment.value)%p=(next.root.val : Int) ∧
      ((state.residue.val : Int)*adjustment.value*adjustment.value)%p=(next.residue.val : Int) ∧
      (adjustment.value*adjustment.value)%p=(next.factor.val : Int) := by
  dsimp only
  rw [SEATonelliUpdateWork.adjustment_manual_value]
  exact ⟨reduced_product p state.root (SEATonelliStep59.adjustment state index),
    unreduced_triple p state.residue (SEATonelliStep59.adjustment state index),
    reduced_product p (SEATonelliStep59.adjustment state index) (SEATonelliStep59.adjustment state index)⟩

end Cryptopals.SEATonelliIntegerBridgeWork
