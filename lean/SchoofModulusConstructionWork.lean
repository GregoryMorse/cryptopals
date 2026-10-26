import SchoofFrobeniusWorkMeaning
import SchoofReferenceProductWork

set_option autoImplicit false

/-! Both quotient constructors: computed manual leading inverse, literal
Python coefficient map versus normalized C# polynomial multiplication,
exact monic encoding and complete one-time arithmetic work. -/
namespace Cryptopals.SchoofModulusConstructionWork

open Polynomial SchoofIntBridge SchoofTorsionRing SchoofCanonicalCoefficients
open SchoofFixedCanonicalArrays SchoofSignedProductWork SchoofSchoolbookWork
open SchoofReferenceProductWork

def scaledLow (p : Nat) (initial : List Int) (inverse : Int) : List Int :=
  normalizeIntegerCoefficients p initial inverse

theorem scaled_canonical (p : Nat) (positive : 0 < p) (values : List Int) (inverse : Int) :
    Canonical p (normalizeIntegerCoefficients p values inverse) := by
  intro cell member
  obtain ⟨coefficient,_,rfl⟩ := List.mem_map.mp member
  exact modulo_cell p positive _

theorem trim_append_one (values : List Int) : trimIntegerHighZeros (values++[1])=values++[1] := by
  induction values with
  | nil => simp [trimIntegerHighZeros]
  | cons head tail ih => simp [List.cons_append,trimIntegerHighZeros,ih]

theorem monic_array_normalized (p : Nat) (oneLt : 1 < p) (values : List Int) (valid : Canonical p values) :
    normalizeFieldArray p (values++[1])=values++[1] := by
  have all := SchoofFastReducerWork.modulus_canonical p oneLt values valid
  have mapped : reduceIntegerCoefficients p (values++[1])=values++[1] := by
    change (values++[1]).map (fun cell => cell%(p:Int))=values++[1]
    calc
      _ = (values++[1]).map id := List.map_congr_left (fun cell member => cell_reduced p cell (all cell member))
      _ = _ := List.map_id _
  rw [normalizeFieldArray,mapped,trim_append_one]

theorem leading_cell_one (p : Nat) [Fact (Nat.Prime p)] (lead inverse : Int)
    (law : (lead : ZMod p)*(inverse : ZMod p)=1) : (lead*inverse)%(p:Int)=1 := by
  have field : (((lead*inverse)%(p:Int) : Int) : ZMod p)=(1:Int) := by
    simpa only [cast_mod,Int.cast_mul,Int.cast_one] using law
  have residues := (ZMod.intCast_eq_intCast_iff' ((lead*inverse)%(p:Int)) 1 p).mp field
  rw [cell_reduced p _ (modulo_cell p (Fact.out : Nat.Prime p).pos _),
    cell_reduced p 1 ⟨by decide,by exact_mod_cast (Fact.out : Nat.Prime p).one_lt⟩] at residues
  exact residues

theorem scaled_monic_encoding (p : Nat) [Fact (Nat.Prime p)] (initial : List Int) (lead inverse : Int)
    (law : (lead : ZMod p)*(inverse : ZMod p)=1) :
    normalizeIntegerCoefficients p (initial++[lead]) inverse=scaledLow p initial inverse++[1] := by
  simp only [normalizeIntegerCoefficients,List.map_append,List.map_cons,List.map_nil,leading_cell_one p lead inverse law,scaledLow]

def nativeOutput (csharp : Bool) (p : Nat) (initial : List Int) (lead inverse : Int) : List Int :=
  if csharp then SchoofNewtonCanonicalStep.product true p (initial++[lead]) [inverse]
  else normalizeIntegerCoefficients p (initial++[lead]) inverse

theorem native_output_eq (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)] (initial : List Int) (lead inverse : Int)
    (law : (lead : ZMod p)*(inverse : ZMod p)=1) :
    nativeOutput csharp p initial lead inverse=scaledLow p initial inverse++[1] := by
  cases csharp
  · exact scaled_monic_encoding p initial lead inverse law
  · have multiplied := SchoofNewtonCanonicalStep.product_denotation true p (initial++[lead]) [inverse]
    have constant : denote p [inverse]=C (inverse : ZMod p) := by
      simp [denote,castCoefficients,fromCoefficients_cons,fromCoefficients_empty]
    rw [constant] at multiplied
    have scaled := normalized_polynomial_is_scaled p (initial++[lead]) inverse
    have same := normalizeFieldArray_eq_of_polynomial_eq p _ _ (multiplied.trans scaled.symm)
    rw [scaled_monic_encoding p initial lead inverse law] at same
    have fixed := monic_array_normalized p (Fact.out : Nat.Prime p).one_lt (scaledLow p initial inverse) (scaled_canonical p (Fact.out : Nat.Prime p).pos initial inverse)
    rw [fixed] at same
    simpa only [nativeOutput,SchoofNewtonCanonicalStep.product,↓reduceIte,normalizeFieldArray_idempotent] using same

noncomputable def low (p : Nat) [Fact (Nat.Prime p)] (initial : List Int) (lead : Int) (nonzero : (lead : ZMod p)≠0) : List Int :=
  scaledLow p initial (SchoofReferenceProductWork.inverse p lead nonzero)

noncomputable def output (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)] (initial : List Int) (lead : Int) (nonzero : (lead : ZMod p)≠0) : List Int :=
  nativeOutput csharp p initial lead (SchoofReferenceProductWork.inverse p lead nonzero)

theorem output_encoding (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)] (initial : List Int) (lead : Int) (nonzero : (lead : ZMod p)≠0) :
    output csharp p initial lead nonzero=low p initial lead nonzero++[1] :=
  native_output_eq csharp p initial lead _ (inverse_law p lead nonzero)

theorem low_length (p : Nat) [Fact (Nat.Prime p)] (initial : List Int) (lead : Int) (nonzero : (lead : ZMod p)≠0) :
    (low p initial lead nonzero).length=initial.length := by simp [low,scaledLow,normalizeIntegerCoefficients]

theorem low_canonical (p : Nat) [Fact (Nat.Prime p)] (initial : List Int) (lead : Int) (nonzero : (lead : ZMod p)≠0) :
    Canonical p (low p initial lead nonzero) :=
  scaled_canonical p (Fact.out : Nat.Prime p).pos initial _

theorem output_length (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)] (initial : List Int) (lead : Int) (nonzero : (lead : ZMod p)≠0) :
    (output csharp p initial lead nonzero).length=initial.length+1 := by
  rw [output_encoding,List.length_append,List.length_singleton,low_length]

theorem output_normalized (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)] (initial : List Int) (lead : Int) (nonzero : (lead : ZMod p)≠0) :
    normalizeFieldArray p (output csharp p initial lead nonzero)=output csharp p initial lead nonzero := by
  rw [output_encoding]
  exact monic_array_normalized p (Fact.out : Nat.Prime p).one_lt _ (low_canonical p initial lead nonzero)

theorem output_monic_degree (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)] (initial : List Int) (lead : Int) (nonzero : (lead : ZMod p)≠0) :
    IsMonicOfDegree (denote p (output csharp p initial lead nonzero)) initial.length := by
  rw [show output csharp p initial lead nonzero=normalizeIntegerCoefficients p (initial++[lead]) (SchoofReferenceProductWork.inverse p lead nonzero) from
    (native_output_eq csharp p initial lead _ (inverse_law p lead nonzero)).trans (scaled_monic_encoding p initial lead _ (inverse_law p lead nonzero)).symm]
  exact normalized_modulus_isMonicOfDegree p initial lead _ (inverse_law p lead nonzero)

theorem output_root_iff (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)] {K : Type*} [Field K]
    (hom : ZMod p →+* K) (x : K) (initial : List Int) (lead : Int) (nonzero : (lead : ZMod p)≠0) :
    (denote p (output csharp p initial lead nonzero)).eval₂ hom x=0 ↔ (denote p (initial++[lead])).eval₂ hom x=0 := by
  have encoding := output_encoding csharp p initial lead nonzero
  have scaled := normalized_polynomial_is_scaled p (initial++[lead]) (SchoofReferenceProductWork.inverse p lead nonzero)
  rw [scaled_monic_encoding p initial lead _ (inverse_law p lead nonzero)] at scaled
  change denote p (low p initial lead nonzero++[1])=denote p (initial++[lead])*C (SchoofReferenceProductWork.inverse p lead nonzero : ZMod p) at scaled
  rw [encoding,scaled,Polynomial.eval₂_mul,Polynomial.eval₂_C]
  have law := congrArg hom (inverse_law p lead nonzero)
  simp only [map_mul,map_one] at law
  have inverseNonzero : hom (SchoofReferenceProductWork.inverse p lead nonzero : ZMod p)≠0 := by
    intro zero
    rw [zero,mul_zero] at law
    exact zero_ne_one law
  simp only [mul_eq_zero,inverseNonzero,or_false]

theorem policies_agree (p : Nat) [Fact (Nat.Prime p)] (initial : List Int) (lead : Int) (nonzero : (lead : ZMod p)≠0) :
    output false p initial lead nonzero=output true p initial lead nonzero := by rw [output_encoding,output_encoding]

def inverseCost (p : Nat) (lead : Int) : Nat :=
  let residue := (lead%(p:Int)).toNat
  let terminal := EuclidInverseTrace.terminal (EuclidCoefficientInvariant.initial residue p)
  charge lead p+EuclidInverseWork.cost (EuclidCoefficientInvariant.initial residue p)+
    2*EuclideanWorkBound.divisionCharge terminal.oldS.natAbs p+3*(p.size+1)+20

def inverseBudget (height : Nat) : Nat := (2*height+1)^2+EuclidInverseWork.inverseBudget height

theorem inverse_cost_bound (p height : Nat) (positive : 0 < p) (within : p < 2^height) (lead : Int) (leadBound : lead.natAbs.size ≤ height) :
    inverseCost p lead ≤ inverseBudget height := by
  have residueNonnegative : 0 ≤ lead%(p:Int) := Int.emod_nonneg _ (by omega)
  have residueSmall : lead%(p:Int)<(p:Int) := Int.emod_lt_of_pos _ (by omega)
  have residueBound : (lead%(p:Int)).toNat ≤ p := by omega
  have core := EuclidInverseWork.wrapper_cost_bound (lead%(p:Int)).toNat p height positive residueBound within
  have charged := SchoofSubtractionRowWork.charge_of_sizes lead p height height leadBound (Nat.size_le.mpr within)
  have same : height+height+1=2*height+1 := by omega
  rw [same] at charged
  unfold inverseCost inverseBudget EuclidInverseWork.wrapperCost at *
  dsimp only at *
  omega

def mapCost (p : Nat) (values : List Int) (inverse : Int) : Nat :=
  (values.map (fun cell => charge cell inverse+charge (cell*inverse) p+4)).sum+1

def mapBudget (height width : Nat) : Nat :=
  width*((2*height+1)^2+(3*height+1)^2+4)+1

theorem product_bits (height : Nat) (left right : Int) (hl : left.natAbs.size ≤ height) (hr : right.natAbs.size ≤ height) :
    (left*right).natAbs.size ≤ 2*height := by
  have l := Nat.size_le.mp hl
  have r := Nat.size_le.mp hr
  have product := (Nat.mul_le_mul_left left.natAbs r.le).trans_lt
    (Nat.mul_lt_mul_of_pos_right l (by positivity : 0<2^height))
  apply Nat.size_le.mpr
  simpa only [Int.natAbs_mul,pow_add,two_mul] using product

theorem map_cost_bound (p height width : Nat) (within : p < 2^height) (values : List Int) (bounded : Bounded height width values)
    (inverse : Int) (inverseBound : inverse.natAbs.size ≤ height) : mapCost p values inverse ≤ mapBudget height width := by
  have cells := SchoofSubtractionRowWork.sum_map_bound values (fun cell => charge cell inverse+charge (cell*inverse) p+4)
    ((2*height+1)^2+(3*height+1)^2+4) (by
      intro cell member
      have a := SchoofSubtractionRowWork.charge_of_sizes cell inverse height height (bounded.2 cell member) inverseBound
      have b := SchoofSubtractionRowWork.charge_of_sizes (cell*inverse) p (2*height) height
        (product_bits height cell inverse (bounded.2 cell member) inverseBound) (Nat.size_le.mpr within)
      have first : height+height+1=2*height+1 := by omega
      have second : 2*height+height+1=3*height+1 := by omega
      rw [first] at a
      rw [second] at b
      omega)
  have scaled := Nat.mul_le_mul_right ((2*height+1)^2+(3*height+1)^2+4) bounded.1
  unfold mapCost mapBudget
  omega

noncomputable def cost (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)] (initial : List Int) (lead : Int) (nonzero : (lead : ZMod p)≠0) : Nat :=
  let inverse := SchoofReferenceProductWork.inverse p lead nonzero
  inverseCost p lead+
    (if csharp then SchoofKaratsubaBitBudget.normalizedCost false p (initial++[lead]) [inverse]
      else mapCost p (initial++[lead]) inverse)+(initial.length+1)+6

def budget (csharp : Bool) (height width : Nat) : Nat :=
  inverseBudget height+(if csharp then SchoofPolynomialArithmeticWork.multiplicationBudget height width else mapBudget height width)+width+6

theorem cost_bound (csharp : Bool) (p height width : Nat) [Fact (Nat.Prime p)] (within : p < 2^height)
    (initial : List Int) (lead : Int) (nonzero : (lead : ZMod p)≠0) (bounded : Bounded height width (initial++[lead])) :
    cost csharp p initial lead nonzero ≤ budget csharp height width := by
  have prime : Nat.Prime p := Fact.out
  let inverse := SchoofReferenceProductWork.inverse p lead nonzero
  have inverseValid := inverse_canonical p lead nonzero
  have inverseBits : inverse.natAbs.size ≤ height := Nat.size_le.mpr ((cell_nat_abs p inverse inverseValid).trans within)
  have leadBits := bounded.2 lead (List.mem_append_right _ (List.mem_singleton_self _))
  have inverseWork := inverse_cost_bound p height prime.pos within lead leadBits
  have widthPositive : 0<width := by have := bounded.1; simp only [List.length_append,List.length_singleton] at this; omega
  have singleton : Bounded height width [inverse] := ⟨by simp only [List.length_singleton]; omega,by intro cell member; rw [List.mem_singleton] at member; simpa only [member] using inverseBits⟩
  have mapWork := map_cost_bound p height width within (initial++[lead]) bounded inverse inverseBits
  have mulWork := normalized_cost_bound false p height width within (initial++[lead]) [inverse] bounded singleton
  have length := bounded.1
  simp only [List.length_append,List.length_singleton] at length
  unfold cost budget
  dsimp only [inverse] at *
  cases csharp <;> simp only [Bool.false_eq_true,↓reduceIte] <;> omega

end Cryptopals.SchoofModulusConstructionWork
