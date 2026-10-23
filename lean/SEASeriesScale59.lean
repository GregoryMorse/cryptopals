import SEAElkiesKernelSeriesExtraction

set_option autoImplicit false
set_option maxHeartbeats 1400000

/-! Exact weight covariance of the finite series operations used by
Elkies kernel extraction. Dilation multiplies cell n by q^n; it commutes
with every convolution, exponential and descending subtraction, including
truncated zero cells. No analytic or successful-recovery premise is used. -/
namespace Cryptopals.SEASeriesScale59

open SEAEtaPhase SEAEtaFormalLaurent SEAEtaPowerStreams SEAEtaJTriangular SEAEtaJExtraction
open SEAElkiesKernelSeriesExtraction

variable {F : Type*} [Field F]

def dilate (q : F) (u : ℕ → F) (n : ℕ) : F := q^n*u n

theorem convolution_scale (q : F) (u v : ℕ → F) (n : ℕ) :
    convolutionCoefficient (dilate q u) (dilate q v) n=
      q^n*convolutionCoefficient u v n := by
  unfold convolutionCoefficient dilate
  rw [Finset.mul_sum]
  apply Finset.sum_congr rfl
  intro k member
  have within := Finset.mem_range.mp member
  have powers : q^k*q^(n-k)=q^n := by rw [← pow_add, Nat.add_sub_of_le (by omega)]
  calc
    _ = (q^k*q^(n-k))*(u k*v (n-k)) := by ring
    _ = _ := by rw [powers]

theorem power_stream_scale (q : F) (u : ℕ → F) (i n : ℕ) :
    powerStream (dilate q u) i n=q^n*powerStream u i n := by
  induction i generalizing n with
  | zero =>
    by_cases zero : n=0
    · subst n; simp [powerStream, oneStream]
    · simp [powerStream, oneStream, zero]
  | succ i ih =>
    change convolutionCoefficient (powerStream (dilate q u) i) (dilate q u) n=_
    have previous : powerStream (dilate q u) i=dilate q (powerStream u i) := funext ih
    rw [previous, convolution_scale]
    rfl

theorem normalized_cell_scale (q : F) (unit coefficients : ℕ → F) (d n : ℕ) :
    normalizedPolynomialCell (dilate q unit) (dilate q coefficients) d n=
      q^n*normalizedPolynomialCell unit coefficients d n := by
  unfold normalizedPolynomialCell
  rw [Finset.mul_sum]
  apply Finset.sum_congr rfl
  intro k member
  have within := Finset.mem_range.mp member
  rw [power_stream_scale]
  change (q^k*coefficients k)*(q^(n-k)*powerStream unit (d-k) (n-k))=_
  have powers : q^k*q^(n-k)=q^n := by rw [← pow_add, Nat.add_sub_of_le (by omega)]
  calc
    _ = (q^k*q^(n-k))*(coefficients k*powerStream unit (d-k) (n-k)) := by ring
    _ = _ := by rw [powers]

theorem extracted_prefix_scale (q : F) (unit target : ℕ → F) (d steps n : ℕ) :
    extractedPrefix (dilate q unit) (dilate q target) d steps n=
      q^n*extractedPrefix unit target d steps n := by
  induction steps generalizing n with
  | zero => simp [extractedPrefix]
  | succ steps ih =>
    have previous : extractedPrefix (dilate q unit) (dilate q target) d steps=
        dilate q (extractedPrefix unit target d steps) := funext ih
    rw [extractedPrefix, previous, normalized_cell_scale]
    by_cases here : n=steps
    · subst n
      simp only [Function.update_self, extractedPrefix, dilate]
      ring
    · simp only [Function.update_of_ne here, dilate, extractedPrefix]

theorem exp_stream_scale (q : F) (logarithm : ℕ → F) (n : ℕ) :
    expStream (dilate q logarithm) n=q^n*expStream logarithm n := by
  induction n using Nat.strong_induction_on with
  | h n ih =>
    cases n with
    | zero => simp [expStream]
    | succ m =>
      rw [expStream, expStream]
      have sumScale : (∑ j : Fin (m+1),
          ((m+1-j:ℕ):F)*dilate q logarithm (m+1-j)*expStream (dilate q logarithm) j)=
          q^(m+1)*(∑ j : Fin (m+1),
            ((m+1-j:ℕ):F)*logarithm (m+1-j)*expStream logarithm j) := by
        rw [Finset.mul_sum]
        apply Finset.sum_congr rfl
        intro j _
        rw [ih j j.isLt]
        unfold dilate
        have powers : q^(m+1-j.val)*q^j.val=q^(m+1) := by
          rw [← pow_add, Nat.sub_add_cancel (by omega)]
        calc
          _ = (q^(m+1-j.val)*q^j.val)*(((m+1-j:ℕ):F)*logarithm (m+1-j)*expStream logarithm j) := by ring
          _ = _ := by rw [powers]
      rw [sumScale]
      ring

theorem wp_unit_scale (q : F) (coefficients : ℕ → F) (n : ℕ) :
    wpUnit (fun k => q^(k+1)*coefficients k) n=dilate q (wpUnit coefficients) n := by
  cases n with
  | zero => simp [wpUnit, dilate]
  | succ n =>
    cases n with
    | zero => simp [wpUnit, dilate]
    | succ n => simp only [wpUnit, dilate, Nat.add_assoc]

theorem elkies_logarithm_scale (q : F) (ell : ℕ) (coordinateSum : F)
    (source target : ℕ → F) (n : ℕ) :
    elkiesLogarithm ell (q*coordinateSum)
        (fun k => q^(k+1)*source k) (fun k => q^(k+1)*target k) n=
      dilate q (elkiesLogarithm ell coordinateSum source target) n := by
  cases n with
  | zero => simp [elkiesLogarithm, dilate]
  | succ n =>
    cases n with
    | zero => simp [elkiesLogarithm, dilate]
    | succ n =>
      simp only [elkiesLogarithm, dilate, Nat.add_assoc]
      ring

theorem kernel_coefficient_scale (q : F) (coefficients logarithm : ℕ → F) (d degree : ℕ) :
    kernelCoefficient (fun k => q^(k+1)*coefficients k) (dilate q logarithm) d degree=
      q^(d-degree)*kernelCoefficient coefficients logarithm d degree := by
  by_cases within : degree≤d
  · simp only [kernelCoefficient, within, ite_true, extracted]
    rw [show wpUnit (fun k => q^(k+1)*coefficients k)=dilate q (wpUnit coefficients) from
        funext (wp_unit_scale q coefficients),
      show expStream (dilate q logarithm)=dilate q (expStream logarithm) from
        funext (exp_stream_scale q logarithm), extracted_prefix_scale]
  · simp [kernelCoefficient, within]

end Cryptopals.SEASeriesScale59
