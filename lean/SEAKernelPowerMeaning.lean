import SEAKernelPowerPrograms

set_option autoImplicit false
set_option Elab.async false

/-! The cached table entries are the actual formal-series powers through
the original precision. Coefficients outside that precision are never used
as an input refinement premise. Both hosts retain the same integer arrays,
despite their different zero-product policies. -/
namespace Cryptopals.SEAKernelPowerMeaning

open SEAKernelPowerPrograms SEAEtaPowerStreams

attribute [local irreducible] run SEAKernelMultiplyWork.compute

theorem current_field (csharp : Bool) (p degree : Nat) (positive : 0<p) (base : List Int) (count : Nat) :
    ∀ n, n<degree+1 → ((run csharp p degree base count).state.current.getD n 0 : ZMod p)=
      powerStream (fun i => (base.getD i 0 : ZMod p)) count n := by
  induction count with
  | zero =>
    intro n within
    rw [run]
    exact SEAKernelPowerBuffers.one_field p degree n within
  | succ count ih =>
    intro n within
    rw [run]
    change ((SEAKernelMultiplyWork.compute csharp p (run csharp p degree base count).state.current base (degree+1)).values.getD n 0 : ZMod p)=_
    rw [SEAKernelMultiplyWork.result_coefficient csharp p positive _ base (degree+1) n within,powerStream]
    simp only [SEAEtaPhase.convolutionCoefficient]
    apply Finset.sum_congr rfl
    intro i membership
    have index := Finset.mem_range.mp membership
    rw [ih i (by omega)]

theorem retained_field (csharp : Bool) (p degree : Nat) (positive : 0<p) (base : List Int) (count i : Nat)
    (retained : i ≤ count) (n : Nat) (within : n<degree+1) :
    ((run csharp p degree base count).state.retained i |>.getD n 0 : ZMod p)=
      powerStream (fun j => (base.getD j 0 : ZMod p)) i n := by
  rw [retained_at csharp p degree base count i retained]
  exact current_field csharp p degree positive base i n within

theorem unit_retained_field (csharp : Bool) (p degree : Nat) [Fact (Nat.Prime p)] (coefficients : List Int)
    (count i : Nat) (retained : i ≤ count) (n : Nat) (within : n<degree+1) :
    ((run csharp p degree (SEAKernelPowerBuffers.unit coefficients) count).state.retained i |>.getD n 0 : ZMod p)=
      powerStream (SEAElkiesKernelSeriesExtraction.wpUnit (fun j => (coefficients.getD j 0 : ZMod p))) i n := by
  rw [retained_field csharp p degree (Fact.out : Nat.Prime p).pos _ count i retained n within]
  have base : (fun j => ((SEAKernelPowerBuffers.unit coefficients).getD j 0 : ZMod p))=
      SEAElkiesKernelSeriesExtraction.wpUnit (fun j => (coefficients.getD j 0 : ZMod p)) :=
    funext (SEAKernelPowerBuffers.unit_field p coefficients)
  rw [base]

theorem retained_formal_power (csharp : Bool) (p degree : Nat) [Fact (Nat.Prime p)] (coefficients : List Int)
    (count i : Nat) (retained : i ≤ count) (n : Nat) (within : n<degree+1) :
    ((run csharp p degree (SEAKernelPowerBuffers.unit coefficients) count).state.retained i |>.getD n 0 : ZMod p)=
      PowerSeries.coeff n ((SEAEtaFormalLaurent.formalPower
        (SEAElkiesKernelSeriesExtraction.wpUnit (fun j => (coefficients.getD j 0 : ZMod p))))^i) := by
  rw [unit_retained_field csharp p degree coefficients count i retained n within,power_stream_coefficient]

theorem power_prefix_congr (p precision : Nat) (first second : Nat → ZMod p)
    (same : ∀ n, n<precision → first n=second n) (count : Nat) :
    ∀ n, n<precision → powerStream first count n=powerStream second count n := by
  induction count with
  | zero => intro n _; rfl
  | succ count ih =>
    intro n within
    simp only [powerStream,SEAEtaPhase.convolutionCoefficient]
    apply Finset.sum_congr rfl
    intro i membership
    have index := Finset.mem_range.mp membership
    rw [ih i (by omega),same (n-i) (by omega)]

theorem current_host_agreement (p degree : Nat) (positive : 0<p) (base : List Int) (count : Nat) :
    (run false p degree base count).state.current=(run true p degree base count).state.current := by
  induction count with
  | zero => rw [run,run]
  | succ count ih =>
    rw [run,run]
    change (SEAKernelMultiplyWork.compute false p (run false p degree base count).state.current base (degree+1)).values=_
    rw [ih]
    exact SEAKernelMultiplyWork.host_values_agree p positive _ base (degree+1)

theorem retained_host_agreement (p degree : Nat) (positive : 0<p) (base : List Int) (count i : Nat) :
    (run false p degree base count).state.retained i=(run true p degree base count).state.retained i := by
  by_cases within : i ≤ count
  · rw [retained_at false p degree base count i within,retained_at true p degree base count i within]
    exact current_host_agreement p degree positive base i
  · rw [retained_future false p degree base count i (by omega),retained_future true p degree base count i (by omega)]

end Cryptopals.SEAKernelPowerMeaning
