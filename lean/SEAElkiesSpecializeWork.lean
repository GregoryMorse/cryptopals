import SEAElkiesRelationInput
import SEAElkiesSpecializeHeader
import SEAElkiesSpecializeRowsWork

set_option autoImplicit false
set_option Elab.async false

/-! Complete public relation specialization in the parent's prime-field
domain. The source field-compatibility guard precedes every Horner row.
All rows, container growth and final copying are charged from original
relation envelopes, including incompatible-metadata rejection. -/
namespace Cryptopals.SEAElkiesSpecializeWork

open SEASeriesReductionWork

structure Report where
  values : Option (List Int)
  work : Nat

def targetContext (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)] : Context :=
  SEAElkiesRelationInput.context csharp p false

def compute (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)] (j : Int)
    (relation : SEAEtaGeneratorWork.Relation) : Report :=
  let header := SEAElkiesSpecializeHeader.compute p relation.modulus
  if header.accepted then
    let done := SEAElkiesSpecializeRowsWork.compute (targetContext csharp p) p j relation.coefficients
    ⟨some done.values,header.work+done.work+3⟩
  else ⟨none,header.work+1⟩

def budget (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)]
    (count width coefficientBits jBits metadataBits : Nat) : Nat :=
  SEAElkiesSpecializeHeader.budget p metadataBits+
    SEAElkiesSpecializeRowsWork.budget (targetContext csharp p) p count width coefficientBits jBits+3

theorem complete_cost (csharp : Bool) (p count width coefficientBits jBits metadataBits : Nat) [Fact (Nat.Prime p)]
    (j : Int) (jBound : j.natAbs.size ≤ jBits) (relation : SEAEtaGeneratorWork.Relation)
    (metadataBound : ∀ q,relation.modulus=some q → q.size ≤ metadataBits)
    (bounded : SEAEtaNormalizeWork.InputsBounded relation.coefficients width coefficientBits)
    (shape : relation.coefficients.length ≤ count) :
    (compute csharp p j relation).work ≤ budget csharp p count width coefficientBits jBits metadataBits := by
  have headerCost := SEAElkiesSpecializeHeader.complete_cost p metadataBits relation.modulus metadataBound
  have rowsCost := SEAElkiesSpecializeRowsWork.complete_cost (targetContext csharp p) p count width coefficientBits jBits
    rfl j jBound relation.coefficients bounded shape
  unfold compute
  dsimp only
  split_ifs <;> dsimp only <;> unfold budget <;> omega

theorem accepted_result (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)] (j : Int)
    (relation : SEAEtaGeneratorWork.Relation)
    (accepted : (SEAElkiesSpecializeHeader.compute p relation.modulus).accepted=true) :
    compute csharp p j relation=
      ⟨some (SEAElkiesSpecializeRowsWork.compute (targetContext csharp p) p j relation.coefficients).values,
        (SEAElkiesSpecializeHeader.compute p relation.modulus).work+
          (SEAElkiesSpecializeRowsWork.compute (targetContext csharp p) p j relation.coefficients).work+3⟩ := by
  simp only [compute,ite_eq_left accepted]

theorem rejected_prefix (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)] (j : Int)
    (relation : SEAEtaGeneratorWork.Relation)
    (rejected : (SEAElkiesSpecializeHeader.compute p relation.modulus).accepted=false) :
    compute csharp p j relation=⟨none,(SEAElkiesSpecializeHeader.compute p relation.modulus).work+1⟩ := by
  simp only [compute,rejected,Bool.false_eq_true,ite_false]

theorem returned_details (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)] (j : Int)
    (relation : SEAEtaGeneratorWork.Relation) (values : List Int)
    (returned : (compute csharp p j relation).values=some values) :
    (SEAElkiesSpecializeHeader.compute p relation.modulus).accepted=true ∧
      values=(SEAElkiesSpecializeRowsWork.compute (targetContext csharp p) p j relation.coefficients).values := by
  unfold compute at returned
  dsimp only at returned
  split_ifs at returned with accepted
  exact ⟨accepted,(Option.some.inj returned).symm⟩

theorem returned_values (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)] (j : Int)
    (relation : SEAEtaGeneratorWork.Relation) (values : List Int)
    (returned : (compute csharp p j relation).values=some values) :
    values=SEAEtaHostSpecialize.specializeRows p j relation.coefficients := by
  rw [(returned_details csharp p j relation values returned).2]
  exact SEAElkiesSpecializeRowsWork.values_exact (targetContext csharp p) p rfl j relation.coefficients

theorem returned_length (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)] (j : Int)
    (relation : SEAEtaGeneratorWork.Relation) (values : List Int)
    (returned : (compute csharp p j relation).values=some values) : values.length=relation.coefficients.length := by
  rw [(returned_details csharp p j relation values returned).2]
  exact SEAElkiesSpecializeRowsWork.output_length (targetContext csharp p) p j relation.coefficients

theorem returned_canonical (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)] (j : Int)
    (relation : SEAEtaGeneratorWork.Relation) (values : List Int)
    (returned : (compute csharp p j relation).values=some values) :
    ∀ value∈values,0 ≤ value ∧ value < (p : Int) := by
  rw [(returned_details csharp p j relation values returned).2]
  exact SEAElkiesSpecializeRowsWork.output_canonical (targetContext csharp p) p rfl j relation.coefficients

theorem returned_bits (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)] (j : Int)
    (relation : SEAEtaGeneratorWork.Relation) (values : List Int)
    (returned : (compute csharp p j relation).values=some values) : Bounded values p.size := by
  rw [(returned_details csharp p j relation values returned).2]
  exact SEAElkiesSpecializeRowsWork.output_bits (targetContext csharp p) p rfl j relation.coefficients

theorem field_value (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)] (j : Int)
    (relation : SEAEtaGeneratorWork.Relation) (values : List Int)
    (returned : (compute csharp p j relation).values=some values) :
    SchoofTorsionRing.fromCoefficients (SchoofIntBridge.castCoefficients p values)=
      SchoofTorsionRing.fromCoefficients (relation.coefficients.map (fun row =>
        Polynomial.eval (j : ZMod p) (SchoofTorsionRing.fromCoefficients (SchoofIntBridge.castCoefficients p row)))) := by
  rw [returned_values csharp p j relation values returned]
  exact SEAEtaHostSpecialize.specialize_rows_correct p j relation.coefficients

theorem host_agreement (left right : Bool) (p : Nat) [Fact (Nat.Prime p)] (j : Int)
    (relation : SEAEtaGeneratorWork.Relation) :
    (compute left p j relation).values=(compute right p j relation).values := by
  unfold compute
  dsimp only
  split_ifs
  · dsimp only
    rw [SEAElkiesSpecializeRowsWork.values_exact (targetContext left p) p rfl,
      SEAElkiesSpecializeRowsWork.values_exact (targetContext right p) p rfl]
  · rfl

end Cryptopals.SEAElkiesSpecializeWork
