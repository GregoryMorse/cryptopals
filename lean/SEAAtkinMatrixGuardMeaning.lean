import SEAAtkinScalarPowerWork
import SEAAtkinMatrixPowerMeaning
import SEAAtkinOrder

set_option autoImplicit false
set_option Elab.async false

/-! The literal scalar test is exactly nonzero scalar-matrix equality
on reached canonical outputs. Its actual integer power therefore supplies
the existing exact PGL-order criterion, without commuting matrices or
assuming that an executed power is already correct. -/
namespace Cryptopals.SEAAtkinMatrixGuardMeaning

open SEAAtkinMatrixWork SEAAtkinMatrixMeaning

theorem scalar_field (csharp : Bool) (p : Nat) (large : 1<p) (value : Value) (canonical : Canonical p value) :
    SEAAtkinMatrixGuardWork.scalarValue csharp value=true ↔
      ∃ scalar : ZMod p,scalar≠0 ∧ denote p value=scalar • 1 := by
  rw [SEAAtkinMatrixGuardWork.scalar_iff]
  have zeroRange : (0 : Int)≤0 ∧ (0 : Int)<p := ⟨by omega,by omega⟩
  constructor
  · rintro ⟨b,c,equal,nonzero⟩
    have castNonzero : (value.a : ZMod p)≠0 := by
      intro vanishes
      apply nonzero
      exact canonical_cast_injective p value.a 0 canonical.1 zeroRange (by simpa only [Int.cast_zero] using vanishes)
    refine ⟨value.a,castNonzero,?_⟩
    ext i j
    fin_cases i <;> fin_cases j <;>
      simp [denote,SEAAtkinCompanion.matrix,b,c,←equal]
  · rintro ⟨scalar,nonzero,equal⟩
    have a : (value.a : ZMod p)=scalar := by
      simpa [denote,SEAAtkinCompanion.matrix] using congrArg (fun m => m 0 0) equal
    have b : (value.b : ZMod p)=0 := by
      simpa [denote,SEAAtkinCompanion.matrix] using congrArg (fun m => m 0 1) equal
    have c : (value.c : ZMod p)=0 := by
      simpa [denote,SEAAtkinCompanion.matrix] using congrArg (fun m => m 1 0) equal
    have d : (value.d : ZMod p)=scalar := by
      simpa [denote,SEAAtkinCompanion.matrix] using congrArg (fun m => m 1 1) equal
    refine ⟨canonical_cast_injective p value.b 0 canonical.2.1 zeroRange (by simpa only [Int.cast_zero] using b),
      canonical_cast_injective p value.c 0 canonical.2.2.1 zeroRange (by simpa only [Int.cast_zero] using c),
      canonical_cast_injective p value.a value.d canonical.1 canonical.2.2.2 (a.trans d.symm),?_⟩
    intro zero
    apply nonzero
    rw [←a,zero,Int.cast_zero]

theorem scalar_power_field (csharp : Bool) (p exponent : Nat) (large : 1<p) (base : Value) :
    (SEAAtkinScalarPowerWork.compute csharp p base exponent).value=true ↔
      ∃ scalar : ZMod p,scalar≠0 ∧ denote p base^exponent=scalar • 1 := by
  change SEAAtkinMatrixGuardWork.scalarValue csharp (SEAAtkinMatrixPowerWork.compute csharp p base exponent).value=true ↔ _
  rw [scalar_field csharp p large _ (SEAAtkinMatrixPowerWork.result_canonical csharp p exponent large base),
    SEAAtkinMatrixPowerMeaning.compute_field csharp p exponent (by omega) base]

theorem scalar_power_host_agreement (p exponent : Nat) (large : 1<p) (base : Value) :
    (SEAAtkinScalarPowerWork.compute false p base exponent).value=
      (SEAAtkinScalarPowerWork.compute true p base exponent).value := by
  unfold SEAAtkinScalarPowerWork.compute
  dsimp only
  rw [SEAAtkinMatrixPowerMeaning.host_agreement p exponent (by omega) base,
    SEAAtkinMatrixGuardWork.scalar_host_agreement]

theorem companion_field (csharp : Bool) (p : Nat) (positive : 0<p) (trace determinant : Int) :
    denote p (SEAAtkinMatrixGuardWork.companion csharp p trace determinant)=
      SEAAtkinCompanion.companion (trace : ZMod p) (determinant : ZMod p) := by
  ext i j
  fin_cases i <;> fin_cases j <;>
    simp [denote,SEAAtkinMatrixGuardWork.companion,SEAAtkinCompanion.matrix,SEAAtkinCompanion.companion,
      SEAFieldScalarWork.normalize_field csharp p positive]

theorem companion_determinant (csharp : Bool) (p : Nat) (positive : 0<p) (trace determinant : Int) :
    (denote p (SEAAtkinMatrixGuardWork.companion csharp p trace determinant)).det=(determinant : ZMod p) := by
  rw [companion_field csharp p positive trace determinant]
  simp [SEAAtkinCompanion.companion,Matrix.det_fin_two]

theorem prime_divisor_transport (csharp : Bool) (p order : Nat) (large : 1<p) (base : Value) :
    ((SEAAtkinScalarPowerWork.compute csharp p base order).value=true ∧
      ∀ q : Nat,q.Prime→q∣order→(SEAAtkinScalarPowerWork.compute csharp p base (order/q)).value≠true) ↔
        SEAAtkinOrder.PrimeDivisorTest (denote p base) order := by
  constructor
  · rintro ⟨whole,proper⟩
    refine ⟨(scalar_power_field csharp p order large base).mp whole,?_⟩
    intro q prime divides scalar
    exact proper q prime divides ((scalar_power_field csharp p (order/q) large base).mpr scalar)
  · rintro ⟨whole,proper⟩
    refine ⟨(scalar_power_field csharp p order large base).mpr whole,?_⟩
    intro q prime divides scalar
    exact proper q prime divides ((scalar_power_field csharp p (order/q) large base).mp scalar)

theorem projective_test_exact (csharp : Bool) (p order : Nat) [Fact (Nat.Prime p)]
    (positive : 0<order) (base : Value) (invertible : (denote p base).det≠0) :
    ((SEAAtkinScalarPowerWork.compute csharp p base order).value=true ∧
      ∀ q : Nat,q.Prime→q∣order→(SEAAtkinScalarPowerWork.compute csharp p base (order/q)).value≠true) ↔
        SEAAtkinCompanion.HasProjectiveOrder (denote p base) order := by
  rw [prime_divisor_transport csharp p order (Fact.out : Nat.Prime p).one_lt base]
  let g := Matrix.GeneralLinearGroup.mkOfDetNeZero (denote p base) invertible
  exact SEAAtkinOrder.prime_divisor_test_exact g order positive

theorem companion_projective_test_exact (csharp : Bool) (p order : Nat) [Fact (Nat.Prime p)]
    (positive : 0<order) (trace determinant : Int) (nonzero : (determinant : ZMod p)≠0) :
    ((SEAAtkinScalarPowerWork.compute csharp p (SEAAtkinMatrixGuardWork.companion csharp p trace determinant) order).value=true ∧
      ∀ q : Nat,q.Prime→q∣order→(SEAAtkinScalarPowerWork.compute csharp p
        (SEAAtkinMatrixGuardWork.companion csharp p trace determinant) (order/q)).value≠true) ↔
        SEAAtkinCompanion.HasProjectiveOrder (SEAAtkinCompanion.companion (trace : ZMod p) (determinant : ZMod p)) order := by
  have prime := (Fact.out : Nat.Prime p)
  rw [projective_test_exact csharp p order positive _ (by rw [companion_determinant csharp p prime.pos trace determinant]; exact nonzero),
    companion_field csharp p prime.pos trace determinant]

theorem complete_correctness (csharp : Bool) (p exponent : Nat) (large : 1<p) (base : Value) :
    (SEAAtkinScalarPowerWork.compute csharp p base exponent).work≤
      SEAAtkinScalarPowerWork.budget p (SEAAtkinMatrixPowerWork.inputBits base) exponent.size ∧
    ((SEAAtkinScalarPowerWork.compute csharp p base exponent).value=true ↔
      ∃ scalar : ZMod p,scalar≠0 ∧ denote p base^exponent=scalar • 1) :=
  ⟨SEAAtkinScalarPowerWork.original_input_cost csharp p exponent large base,scalar_power_field csharp p exponent large base⟩

end Cryptopals.SEAAtkinMatrixGuardMeaning
