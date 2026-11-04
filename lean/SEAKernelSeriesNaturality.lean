import SEAFieldHostKernel59

set_option autoImplicit false
set_option Elab.async false

/-! All rational operations used in kernel reconstruction commute with a
field embedding. This permits extension-field kernel generators; it does
not restrict the result to rational points over the base field. -/
namespace Cryptopals.SEAKernelSeriesNaturality

open SEAElkiesOdeArrayModel SEAElkiesHostTargetCells
open SEAElkiesKernelSeriesExtraction SEAEtaPowerStreams SEAEtaJTriangular SEAEtaJExtraction

variable {F E : Type*} [Field F] [Field E]

theorem map_host_next (σ : F →+* E) (u : Nat → F) (a b : F) (n : Nat) :
    σ (hostNext u a b n)=hostNext (σ ∘ u) (σ a) (σ b) n := by
  by_cases atThree : n=3 <;>
    simp [hostNext,atThree,map_sum,map_ofNat]

theorem map_host_rows (σ : F →+* E) (a b : F) (count : Nat) :
    ∀ k, σ (hostRows a b count k)=hostRows (σ a) (σ b) count k := by
  induction count with
  | zero => intro k; by_cases h : k=0 <;> simp [hostRows,h]
  | succ count ih =>
    intro k
    have previous : (σ ∘ hostRows a b count)=hostRows (σ a) (σ b) count := funext ih
    by_cases atIndex : k=count+2
    · subst k
      simp only [hostRows,Function.update_self,map_host_next,previous]
    · simpa only [hostRows,Function.update_of_ne atIndex] using ih k

theorem map_host_coefficient (σ : F →+* E) (a b : F) (d k : Nat) :
    σ (hostCurveCoefficient a b d k)=hostCurveCoefficient (σ a) (σ b) d k :=
  map_host_rows σ a b (d-1) (k+1)

theorem map_unit (σ : F →+* E) (source : Nat → F) (n : Nat) :
    σ (wpUnit source n)=wpUnit (σ ∘ source) n := by
  cases n with
  | zero => simp [wpUnit]
  | succ n => cases n <;> simp [wpUnit]

theorem map_logarithm (σ : F →+* E) (ell : Nat) (coordinateSum : F) (source target : Nat → F) (n : Nat) :
    σ (elkiesLogarithm ell coordinateSum source target n)=
      elkiesLogarithm ell (σ coordinateSum) (σ ∘ source) (σ ∘ target) n := by
  cases n with
  | zero => simp [elkiesLogarithm]
  | succ n => cases n <;> simp [elkiesLogarithm,map_ofNat]

theorem map_exponential (σ : F →+* E) (logarithm : Nat → F) (n : Nat) :
    σ (expStream logarithm n)=expStream (σ ∘ logarithm) n := by
  apply exp_stream_unique_prefix (σ ∘ logarithm) (σ ∘ expStream logarithm) n
    (by simp [exp_stream_constant]) _ n (Nat.le_refl _)
  intro k _
  change σ (expStream logarithm (k+1))=_
  rw [exp_stream_source_recurrence]
  simp [map_sum]

theorem map_power (σ : F →+* E) (unit : Nat → F) (count : Nat) :
    ∀ n, σ (powerStream unit count n)=powerStream (σ ∘ unit) count n := by
  induction count with
  | zero => intro n; by_cases h : n=0 <;> simp [powerStream,oneStream,h]
  | succ count ih =>
    intro n
    simp [powerStream,SEAEtaPhase.convolutionCoefficient,map_sum,ih]

theorem map_normalized_cell (σ : F →+* E) (unit coefficients : Nat → F) (d n : Nat) :
    σ (normalizedPolynomialCell unit coefficients d n)=
      normalizedPolynomialCell (σ ∘ unit) (σ ∘ coefficients) d n := by
  simp [normalizedPolynomialCell,map_sum,map_power]

theorem map_extracted_prefix (σ : F →+* E) (unit target : Nat → F) (d count : Nat) :
    ∀ n, σ (extractedPrefix unit target d count n)=extractedPrefix (σ ∘ unit) (σ ∘ target) d count n := by
  induction count with
  | zero => intro n; simp [extractedPrefix]
  | succ count ih =>
    intro n
    have previous : (σ ∘ extractedPrefix unit target d count)=
        extractedPrefix (σ ∘ unit) (σ ∘ target) d count := funext ih
    by_cases atIndex : n=count
    · subst n
      simp only [extractedPrefix,Function.update_self,map_sub,map_normalized_cell,previous,Function.comp_apply]
    · simpa only [extractedPrefix,Function.update_of_ne atIndex] using ih n

theorem map_kernel_coefficient (σ : F →+* E) (source logarithm : Nat → F) (d k : Nat) :
    σ (kernelCoefficient source logarithm d k)=kernelCoefficient (σ ∘ source) (σ ∘ logarithm) d k := by
  have units : (σ ∘ wpUnit source)=wpUnit (σ ∘ source) := funext (map_unit σ source)
  have exponentials : (σ ∘ expStream logarithm)=expStream (σ ∘ logarithm) := funext (map_exponential σ logarithm)
  by_cases inside : k ≤ d
  · simp only [kernelCoefficient,ite_eq_left inside,extracted,map_extracted_prefix,units,exponentials]
  · simp only [kernelCoefficient,ite_eq_right inside,map_zero]

theorem map_host_kernel (σ : F →+* E) (d ell : Nat) (a b targetA targetB coordinateSum : F) :
    (SEAFieldHostKernel59.hostKernel d ell a b targetA targetB coordinateSum).map σ=
      SEAFieldHostKernel59.hostKernel d ell (σ a) (σ b) (σ targetA) (σ targetB) (σ coordinateSum) := by
  have source : (σ ∘ hostCurveCoefficient a b d)=hostCurveCoefficient (σ a) (σ b) d :=
    funext (map_host_coefficient σ a b d)
  have target : (σ ∘ hostCurveCoefficient targetA targetB d)=hostCurveCoefficient (σ targetA) (σ targetB) d :=
    funext (map_host_coefficient σ targetA targetB d)
  have logarithm : (σ ∘ elkiesLogarithm ell coordinateSum (hostCurveCoefficient a b d) (hostCurveCoefficient targetA targetB d))=
      elkiesLogarithm ell (σ coordinateSum) (hostCurveCoefficient (σ a) (σ b) d) (hostCurveCoefficient (σ targetA) (σ targetB) d) := by
    funext n
    simpa only [Function.comp_apply,source,target] using map_logarithm σ ell coordinateSum (hostCurveCoefficient a b d) (hostCurveCoefficient targetA targetB d) n
  apply Polynomial.ext
  intro k
  rw [Polynomial.coeff_map,SEAFieldHostKernel59.host_kernel_coefficient,
    SEAFieldHostKernel59.host_kernel_coefficient,map_kernel_coefficient,source,logarithm]

end Cryptopals.SEAKernelSeriesNaturality
